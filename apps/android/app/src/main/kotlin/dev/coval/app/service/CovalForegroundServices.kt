package dev.coval.app.service

import java.util.concurrent.atomic.AtomicInteger
import android.app.AlarmManager
import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import dev.coval.app.network.BleDoorbellController
import dev.coval.app.network.DiscoveredPeer
import dev.coval.app.network.LanBeaconScanner
import dev.coval.app.network.LivePeerRegistry
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.core.session.BlackBoxLogger
import dev.coval.core.session.PowerAdaptivePolicy
import dev.coval.core.session.ReconnectStateMachine
import java.io.File
import java.net.Inet4Address
import java.util.concurrent.CopyOnWriteArrayList

object UsbWakeBus {
    private val listeners = CopyOnWriteArrayList<(Int, Long) -> Unit>()

    @Volatile
    var lastUsbLoopbackPort: Int = 0
        private set

    fun register(listener: (Int, Long) -> Unit) { listeners.add(listener) }
    fun unregister(listener: (Int, Long) -> Unit) { listeners.remove(listener) }

    fun notifyUsbTunnelReady(port: Int, monoMs: Long) {
        lastUsbLoopbackPort = port
        listeners.forEach { it(port, monoMs) }
    }
}

class LinkForegroundService : Service() {
    companion object {
        private const val CHANNEL_ID = "coval_link_channel"
        private const val NOTIFICATION_ID = 1001
        private const val ALARM_RECONNECT_REQ_CODE = 47821
        private const val ALARM_RESTART_REQ_CODE = 47822
        const val ACTION_START_LINK = "dev.coval.app.action.START_LINK"
        const val ACTION_USB_WAKE = "dev.coval.app.action.USB_WAKE"
        const val ACTION_ALARM_RECONNECT = "dev.coval.app.action.ALARM_RECONNECT"
        const val EXTRA_USB_PORT = "usb_port"
        @Volatile var isScreenInteractive: Boolean = true
            private set
        @Volatile var isDeepStandby: Boolean = false
            private set
        @Volatile private var activeInstance: LinkForegroundService? = null
        fun refreshStandbyListenersNow(context: Context) { activeInstance?.applyStandbyListenerSetting(dev.coval.app.ui.EdgeRelayConfigStore.load(context).localStandbyListenerEnabled) }

        fun startSafely(context: Context, usbPort: Int = 0): Boolean {
            val intent = Intent(context, LinkForegroundService::class.java).apply {
                action = if (usbPort > 0) ACTION_USB_WAKE else ACTION_START_LINK
                if (usbPort > 0) putExtra(EXTRA_USB_PORT, usbPort)
            }
            return try {
                context.startForegroundService(intent)
                true
            } catch (_: ForegroundServiceStartNotAllowedException) {
                false
            }
        }
    }

    private val reconnectSm = ReconnectStateMachine()
    private lateinit var blackBox: BlackBoxLogger
    private lateinit var lanBeaconScanner: LanBeaconScanner
    private var bleDoorbell: BleDoorbellController? = null
    private var peerServer: AndroidPeerServer? = null
    private var connectivityManager: ConnectivityManager? = null
    private var powerManager: PowerManager? = null
    private var alarmManager: AlarmManager? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var shortWakeLock: PowerManager.WakeLock? = null
    private val shortWakeLockRefCount = AtomicInteger(0)
    private val shortWakeLockLock = Any()
    private val lastBgDialMono = HashMap<String, Long>()
    private val disconnectedSinceMono = HashMap<String, Long>()
    private val dialFailStreak = HashMap<String, Int>()
    private var lastNotificationText: String = ""
    @Volatile private var allDisconnectedSinceMono: Long = 0L

    private val peerListener: (List<DiscoveredPeer>) -> Unit = { peers ->
        val trustedIds = AndroidTrustStore.cachedSnapshot().map { it.deviceId }.toSet()
        if (LivePeerRegistry.connectedSnapshot().isNotEmpty() || peers.any { it.deviceId in trustedIds }) exitDeepStandby()
        updateNotificationForConnectionState()
        attemptBackgroundReconnect(peers, force = false)
    }

    private val usbWakeListener: (Int, Long) -> Unit = { port, monoMs ->
        reconnectSm.interruptBackoff(monoMs)
        blackBox.log(monoMs, "info", "transport", "usb_wake_received", details = mapOf("port" to port.toString()))
        UsbHandshakeRunner.dialLoopbackAsync(port, blackBox)
    }

    private val systemNudgeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val action = intent?.action ?: return
            if (action == Intent.ACTION_SCREEN_OFF) {
                isScreenInteractive = false
                if (!PowerAdaptivePolicy.shouldHoldWifiLock(false, MediaCastForegroundService.isRunning)) releaseWifiLock()
                bleDoorbell?.refreshAdvertisingIfPermitted(lowPower = true)
                dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged()
                return
            }
            if (action == Intent.ACTION_POWER_CONNECTED) {
                isScreenInteractive = powerManager?.isInteractive == true
                if (PowerAdaptivePolicy.shouldHoldWifiLock(isScreenInteractive, MediaCastForegroundService.isRunning)) acquireWifiLock()
                triggerReconnectNudge("POWER_CONNECTED")
                return
            }
            if (action == Intent.ACTION_SCREEN_ON || action == Intent.ACTION_USER_PRESENT) {
                isScreenInteractive = true
                if (PowerAdaptivePolicy.shouldHoldWifiLock(isScreenInteractive, MediaCastForegroundService.isRunning)) acquireWifiLock()
                bleDoorbell?.refreshAdvertisingIfPermitted(lowPower = false)
                dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged()
                triggerReconnectNudge(action.substringAfterLast('.'))
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) { triggerReconnectNudge("network_available") }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val hasPrivateIpv4 = linkProperties.linkAddresses.any {
                val addr = it.address
                addr is Inet4Address && !addr.isLoopbackAddress
            }
            if (hasPrivateIpv4) {
                triggerReconnectNudge("ipv4_ready")
            }
        }

        override fun onLost(network: Network) {
            blackBox.log(SystemClock.elapsedRealtime(), "warn", "transport", "network_lost")
            updateNotificationForConnectionState()
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        dev.coval.app.security.AndroidDeviceInfo.init(applicationContext)
        dev.coval.app.security.AndroidTrustStore.init(applicationContext)
        dev.coval.app.network.WifiLanSocketBinder.install(applicationContext)
        AndroidSynergyHub.init(applicationContext)
        blackBox = BlackBoxLogger(File(filesDir, "blackbox"))
        lanBeaconScanner = LanBeaconScanner(blackBox)
        powerManager = getSystemService(PowerManager::class.java)
        isScreenInteractive = powerManager?.isInteractive ?: true
        shortWakeLock = runCatching { powerManager?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "coval:short_op")?.apply { setReferenceCounted(false) } }.getOrNull()
        alarmManager = getSystemService(AlarmManager::class.java)
        connectivityManager = getSystemService(ConnectivityManager::class.java)

        ensureChannel()
        val initialText = "等待附近设备连接"
        lastNotificationText = "Coval|$initialText"
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification("Coval", initialText),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        )

        UsbHandshakeRunner.configureServiceHooks(
            onDisconnected = { peerId, _, _, reason ->
                val now = SystemClock.elapsedRealtime()
                if (reason.contains("Timeout") || reason.contains("Connect") || reason.contains("NoRoute") || reason.contains("UnknownHost")) {
                    synchronized(dialFailStreak) { dialFailStreak[peerId] = (dialFailStreak[peerId] ?: 0) + 1 }
                }
                val delayMs = synchronized(reconnectSm) { reconnectSm.scheduleBackoff(now) }
                blackBox.log(
                    now,
                    "info",
                    "session",
                    "backoff_reconnect_scheduled",
                    peerDeviceId = peerId,
                    details = mapOf("delayMs" to delayMs.toString(), "reason" to reason)
                )
                if (!isDeepStandby) scheduleDozeSafeReconnectAlarm(delayMs)
                updateNotificationForConnectionState()
            },
            withShortWakeLock = { tag, timeoutMs, block ->
                withShortWakeLock(tag, timeoutMs, block)
            }
        )

        UsbWakeBus.register(usbWakeListener)
        LivePeerRegistry.addListener(peerListener)
        lanBeaconScanner.start()
        peerServer = AndroidPeerServer(this, blackBox) { tag, timeoutMs, block ->
            withShortWakeLock(tag, timeoutMs, block)
        }.also { it.start() }
        bleDoorbell = BleDoorbellController(this, blackBox) {
            triggerReconnectNudge("ble_doorbell_wake")
        }.also { it.startIfPermitted() }

        val nudgeFilter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_POWER_CONNECTED)
        }
        ContextCompat.registerReceiver(this, systemNudgeReceiver, nudgeFilter, ContextCompat.RECEIVER_NOT_EXPORTED)
        runCatching { connectivityManager?.registerDefaultNetworkCallback(networkCallback) }
        WifiLinkFlusher.register(this, blackBox) { reason -> triggerReconnectNudge(reason) }
        if (PowerAdaptivePolicy.shouldHoldWifiLock(isScreenInteractive, MediaCastForegroundService.isRunning)) acquireWifiLock()

        updateNotificationForConnectionState()
        attemptBackgroundReconnect(LivePeerRegistry.snapshot(), force = true)
        dev.coval.app.network.WanAutoDialCoordinator.startPassiveOfferPolling(this)
        blackBox.log(SystemClock.elapsedRealtime(), "info", "system", "link_fgs_started")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val now = SystemClock.elapsedRealtime()
        when (intent?.action) {
            ACTION_USB_WAKE -> {
                val port = intent.getIntExtra(EXTRA_USB_PORT, 0)
                if (port in 1..65535) {
                    synchronized(reconnectSm) { reconnectSm.interruptBackoff(now) }
                    blackBox.log(now, "info", "transport", "usb_wake_intent", details = mapOf("port" to port.toString()))
                    UsbHandshakeRunner.dialLoopbackAsync(port, blackBox)
                }
            }
            ACTION_ALARM_RECONNECT -> {
                blackBox.log(now, "info", "session", "alarm_reconnect_wakeup")
                withShortWakeLock("coval:alarm_reconnect", 10_000L) {
                    attemptBackgroundReconnect(LivePeerRegistry.snapshot(), force = false)
                }
            }
            ACTION_START_LINK -> {
                exitDeepStandby()
                bleDoorbell?.startIfPermitted()
                synchronized(reconnectSm) { reconnectSm.interruptBackoff(now) }
                attemptBackgroundReconnect(LivePeerRegistry.snapshot(), force = true)
            }
        }
        return START_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        super.onTaskRemoved(rootIntent)
        if (AndroidTrustStore.loadAll(this).isNotEmpty()) {
            val now = SystemClock.elapsedRealtime()
            val restartIntent = Intent(this, dev.coval.app.network.CovalWakeDoorbellReceiver::class.java).apply { action = ACTION_START_LINK }
            val pi = PendingIntent.getBroadcast(this, ALARM_RESTART_REQ_CODE, restartIntent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
            runCatching {
                alarmManager?.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, now + 1_500L, pi)
            }
        }
    }

    override fun onDestroy() {
        cancelReconnectAlarm()
        dev.coval.app.network.WanAutoDialCoordinator.stopPassiveOfferPolling()
        dev.coval.app.network.WanAutoDialCoordinator.closeAllRelays()
        UsbHandshakeRunner.clearServiceHooks()
        bleDoorbell?.stop()
        bleDoorbell = null
        peerServer?.stop()
        peerServer = null
        lanBeaconScanner.stop()
        LivePeerRegistry.removeListener(peerListener)
        UsbWakeBus.unregister(usbWakeListener)
        runCatching { unregisterReceiver(systemNudgeReceiver) }
        runCatching { connectivityManager?.unregisterNetworkCallback(networkCallback) }
        WifiLinkFlusher.unregister(this)
        releaseWifiLock()
        runCatching { if (shortWakeLock?.isHeld == true) shortWakeLock?.release() }
        activeInstance = null
        shortWakeLock = null
        blackBox.log(SystemClock.elapsedRealtime(), "info", "system", "link_fgs_stopped")
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun acquireWifiLock() {
        if (wifiLock?.isHeld == true) return
        runCatching {
            val wm = applicationContext.getSystemService(WifiManager::class.java)
            @Suppress("DEPRECATION")
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) WifiManager.WIFI_MODE_FULL_LOW_LATENCY else WifiManager.WIFI_MODE_FULL_HIGH_PERF
            wifiLock = (wifiLock ?: wm?.createWifiLock(mode, "coval:link_keepalive")?.apply { setReferenceCounted(false) })?.also { if (!it.isHeld) it.acquire() }
        }
    }

    private fun releaseWifiLock() { runCatching { if (wifiLock?.isHeld == true) wifiLock?.release() } }

    private fun withShortWakeLock(tag: String, timeoutMs: Long, block: () -> Unit) {
        if (powerManager?.isInteractive == true) { block(); return }
        val wl = shortWakeLock
        synchronized(shortWakeLockLock) { shortWakeLockRefCount.incrementAndGet(); runCatching { wl?.acquire(timeoutMs) } }
        try { block() } finally { synchronized(shortWakeLockLock) { if (shortWakeLockRefCount.decrementAndGet() <= 0) { shortWakeLockRefCount.set(0); runCatching { if (wl?.isHeld == true) wl.release() } } } }
    }

    private fun exitDeepStandby() {
        allDisconnectedSinceMono = 0L
        if (isDeepStandby) { isDeepStandby = false; lanBeaconScanner.start(); bleDoorbell?.startIfPermitted(); dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged() }
    }

    private fun applyStandbyListenerSetting(localEnabled: Boolean) {
        if (localEnabled) {
            if (isDeepStandby) { isDeepStandby = false; lanBeaconScanner.start(); bleDoorbell?.startIfPermitted() }
        } else if (allDisconnectedSinceMono > 0L && PowerAdaptivePolicy.isDeepStandby(SystemClock.elapsedRealtime() - allDisconnectedSinceMono)) {
            isDeepStandby = true; cancelReconnectAlarm(); bleDoorbell?.stop(); lanBeaconScanner.stop()
        }
        dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged()
    }

    private fun triggerReconnectNudge(reason: String) {
        val now = SystemClock.elapsedRealtime()
        exitDeepStandby()
        synchronized(reconnectSm) { reconnectSm.interruptBackoff(now) }
        blackBox.log(now, "info", "transport", "network_burst_triggered", details = mapOf("reason" to reason))
        withShortWakeLock("coval:nudge_reconnect", 10_000L) {
            attemptBackgroundReconnect(LivePeerRegistry.snapshot(), force = true)
        }
    }

    private fun attemptBackgroundReconnect(peers: List<DiscoveredPeer>, force: Boolean) {
        val now = SystemClock.elapsedRealtime()
        val connected = LivePeerRegistry.connectedSnapshot()
        val trusted = AndroidTrustStore.loadAll(this)
        if (connected.isNotEmpty() || trusted.isEmpty()) {
            exitDeepStandby()
        } else {
            if (allDisconnectedSinceMono == 0L) allDisconnectedSinceMono = now
            if (!force && PowerAdaptivePolicy.isDeepStandby(now - allDisconnectedSinceMono)) {
                val keepLocal = PowerAdaptivePolicy.shouldKeepLocalStandbyListeners(true, dev.coval.app.ui.EdgeRelayConfigStore.load(this).localStandbyListenerEnabled)
                if (!keepLocal) {
                    if (!isDeepStandby) { isDeepStandby = true; cancelReconnectAlarm(); bleDoorbell?.stop(); lanBeaconScanner.stop(); dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged() }
                    return
                }
                if (isDeepStandby) { isDeepStandby = false; lanBeaconScanner.start(); bleDoorbell?.startIfPermitted(); dev.coval.app.network.WanAutoDialCoordinator.notifyStateChanged() }
            }
        }
        val discoveredById = peers.associateBy { it.deviceId }
        var hasPendingReconnect = false
        val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrDefault("")

        for (tp in trusted) {
            val live = discoveredById[tp.deviceId]
            if (live != null && (live.hostAddress != tp.lastHostAddress || live.controlPort != tp.controlPort)) {
                AndroidTrustStore.saveOrUpdate(this, tp.copy(lastHostAddress = live.hostAddress, controlPort = live.controlPort))
            }
            if (connected.contains(tp.deviceId)) {
                synchronized(disconnectedSinceMono) { disconnectedSinceMono.remove(tp.deviceId) }
                synchronized(dialFailStreak) { dialFailStreak.remove(tp.deviceId) }
                continue
            }
            if (UsbHandshakeRunner.isUserDisconnected(tp.deviceId)) continue
            val host = live?.hostAddress ?: tp.lastHostAddress
            val port = live?.controlPort ?: tp.controlPort
            if (host.isBlank()) continue
            hasPendingReconnect = true
            val downSince = synchronized(disconnectedSinceMono) { disconnectedSinceMono.getOrPut(tp.deviceId) { now } }
            val mobilePeer = tp.platform == "android" || tp.platform == "tablet"
            if (mobilePeer && localId.isNotEmpty() && localId < tp.deviceId && now - downSince < 6_000L) continue
            val prev = synchronized(lastBgDialMono) { lastBgDialMono[tp.deviceId] ?: 0L }
            val fails = synchronized(dialFailStreak) { dialFailStreak[tp.deviceId] ?: 0 }
            val minGapMs = minOf(15_000L shl minOf(fails, 5), 300_000L)
            if (!force && now - prev < minGapMs) continue
            synchronized(lastBgDialMono) { lastBgDialMono[tp.deviceId] = now }
            UsbHandshakeRunner.dialLanAsync(
                host = host,
                port = port,
                blackBox = blackBox,
                isAlreadyTrusted = true,
                expectedPeerId = tp.deviceId
            )
        }

        if (!hasPendingReconnect && connected.isNotEmpty()) {
            synchronized(reconnectSm) { reconnectSm.markConnected(now) }
            cancelReconnectAlarm()
        }
    }

    private fun scheduleDozeSafeReconnectAlarm(delayMs: Long) {
        val triggerAt = SystemClock.elapsedRealtime() + delayMs.coerceAtLeast(2_000L)
        val pi = reconnectAlarmPendingIntent()
        runCatching {
            alarmManager?.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
        }
    }

    private fun cancelReconnectAlarm() { runCatching { alarmManager?.cancel(reconnectAlarmPendingIntent()) } }

    private fun reconnectAlarmPendingIntent(): PendingIntent {
        val intent = Intent(this, dev.coval.app.network.CovalWakeDoorbellReceiver::class.java).apply { action = ACTION_ALARM_RECONNECT }
        return PendingIntent.getBroadcast(this, ALARM_RECONNECT_REQ_CODE, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }

    private fun updateNotificationForConnectionState() {
        val connectedIds = LivePeerRegistry.connectedSnapshot()
        val trusted = AndroidTrustStore.loadAll(this)
        val onlineNames = trusted.filter { it.deviceId in connectedIds }.map { it.deviceName }
        val connectedCount = connectedIds.size
        val title = if (connectedCount > 0) "已连接 $connectedCount 台设备" else "Coval"
        val text = when {
            onlineNames.isNotEmpty() -> "${onlineNames.joinToString("、")} 设备在线"
            connectedCount > 0 -> "$connectedCount 台设备在线"
            else -> "等待附近设备连接"
        }
        val key = "$title|$text"
        if (key == lastNotificationText) return
        lastNotificationText = key
        runCatching {
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, buildNotification(title, text))
        }
    }

    private fun ensureChannel() { getSystemService(NotificationManager::class.java)?.createNotificationChannel(NotificationChannel(CHANNEL_ID, "多设备协同连接", NotificationManager.IMPORTANCE_LOW)) }
    private fun buildNotification(title: String, content: String): Notification = NotificationCompat.Builder(this, CHANNEL_ID).setContentTitle(title).setContentText(content).setSmallIcon(dev.coval.app.R.mipmap.ic_launcher).setOngoing(true).build()
}
