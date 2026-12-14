package dev.coval.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.IBinder
import dev.coval.app.sync.MediaStorePhotoObserver
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class DiscoveredDesktopPeer(
    val serviceName: String,
    val host: String?,
    val port: Int,
)

class CovalForegroundService : Service() {
    private var nsdManager: NsdManager? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var photoObserver: MediaStorePhotoObserver? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        val notification = buildNotification("Coval 无特权协同服务正在运行（_coval._udp.）")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        startLanDiscovery()
        if (_screenshotAutoSyncEnabled.value) {
            startScreenshotObserver()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        _running.value = true
        if (_screenshotAutoSyncEnabled.value && photoObserver == null) {
            startScreenshotObserver()
        } else if (!_screenshotAutoSyncEnabled.value && photoObserver != null) {
            stopScreenshotObserver()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        _running.value = false
        stopScreenshotObserver()
        stopLanDiscovery()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startLanDiscovery() {
        val manager = getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return
        nsdManager = manager
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(service: NsdServiceInfo) {
                @Suppress("DEPRECATION")
                manager.resolveService(
                    service,
                    object : NsdManager.ResolveListener {
                        override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                        override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                            @Suppress("DEPRECATION")
                            val host = serviceInfo.host?.hostAddress
                            val entry = DiscoveredDesktopPeer(
                                serviceName = serviceInfo.serviceName,
                                host = host,
                                port = serviceInfo.port,
                            )
                            _discoveredPeers.value = (_discoveredPeers.value + entry)
                                .distinctBy { it.serviceName }
                        }
                    },
                )
            }

            override fun onServiceLost(service: NsdServiceInfo) {
                _discoveredPeers.value = _discoveredPeers.value.filterNot {
                    it.serviceName == service.serviceName
                }
            }

            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        discoveryListener = listener
        runCatching {
            manager.discoverServices("_coval._udp.", NsdManager.PROTOCOL_DNS_SD, listener)
        }
    }

    private fun stopLanDiscovery() {
        val manager = nsdManager ?: return
        val listener = discoveryListener ?: return
        runCatching { manager.stopServiceDiscovery(listener) }
        discoveryListener = null
    }

    private fun startScreenshotObserver() {
        if (photoObserver != null) return
        val observer = MediaStorePhotoObserver(
            context = applicationContext,
            onAutoStaged = {
                _autoSyncedScreenshots.value = _autoSyncedScreenshots.value + 1
            },
        )
        observer.register()
        photoObserver = observer
    }

    private fun stopScreenshotObserver() {
        photoObserver?.unregister()
        photoObserver = null
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Coval 跨设备后台服务",
            NotificationManager.IMPORTANCE_LOW,
        )
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String): Notification {
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Coval 已就绪 (Tier 1 无特权)")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "coval_connected_channel"
        private const val NOTIFICATION_ID = 1001

        private val _running = MutableStateFlow(false)
        val running: StateFlow<Boolean> = _running.asStateFlow()

        private val _discoveredPeers = MutableStateFlow<List<DiscoveredDesktopPeer>>(emptyList())
        val discoveredPeers: StateFlow<List<DiscoveredDesktopPeer>> = _discoveredPeers.asStateFlow()

        private val _screenshotAutoSyncEnabled = MutableStateFlow(true)
        val screenshotAutoSyncEnabled: StateFlow<Boolean> = _screenshotAutoSyncEnabled.asStateFlow()

        private val _autoSyncedScreenshots = MutableStateFlow(0)
        val autoSyncedScreenshots: StateFlow<Int> = _autoSyncedScreenshots.asStateFlow()

        fun setScreenshotAutoSync(context: Context, enabled: Boolean) {
            _screenshotAutoSyncEnabled.value = enabled
            if (_running.value) {
                start(context)
            }
        }

        fun start(context: Context) {
            val intent = Intent(context, CovalForegroundService::class.java)
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, CovalForegroundService::class.java))
        }
    }
}
