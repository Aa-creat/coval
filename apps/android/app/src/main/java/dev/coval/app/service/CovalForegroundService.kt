package dev.coval.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.MediaScannerConnection
import android.net.Uri
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import android.os.IBinder
import android.provider.OpenableColumns
import dev.coval.app.nativecore.CovalNative
import dev.coval.app.sync.MediaStorePhotoObserver
import dev.coval.app.transport.BluetoothFallbackManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface

data class DiscoveredDesktopPeer(
    val serviceName: String,
    val host: String?,
    val port: Int,
    val source: String = "mDNS",
)

data class PendingPairingRequest(
    val fingerprint: String,
    val deviceName: String,
    val osName: String,
    val sasCode: String,
)

class CovalForegroundService : Service() {
    private var nsdManager: NsdManager? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var photoObserver: MediaStorePhotoObserver? = null
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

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

        startNativeCore()
        acquireMulticastLock()
        startLanDiscoveryAndAdvertise()
        startBluetoothFallback()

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
        serviceScope.cancel()
        stopScreenshotObserver()
        stopBluetoothFallback()
        stopLanDiscovery()
        releaseMulticastLock()
        if (CovalNative.loaded) {
            CovalNative.nativeStopNode()
        }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startNativeCore() {
        if (!CovalNative.loaded) return
        val dlDir = File(
            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
            "Coval",
        ).apply { mkdirs() }
        val extRoot = Environment.getExternalStorageDirectory()
        val vfsRoot = if (extRoot != null && extRoot.canRead()) {
            extRoot.absolutePath
        } else {
            File(filesDir, "vfs").apply { mkdirs() }.absolutePath
        }

        val resJson = CovalNative.nativeStartNode(
            dataDir = filesDir.absolutePath,
            downloadDir = dlDir.absolutePath,
            vfsRoot = vfsRoot,
            deviceName = Build.MODEL ?: "Android Device",
            osName = "Android ${Build.VERSION.RELEASE}",
        )
        val obj = runCatching { JSONObject(resJson) }.getOrNull() ?: return
        if (obj.optBoolean("ok", false)) {
            _localPort.value = obj.optInt("port", 47890)
            _localFingerprint.value = obj.optString("fingerprintHex", "")
            _localIps.value = enumerateLocalIpv4s()
        }

        serviceScope.launch {
            while (isActive) {
                pollNativeEvents()
                delay(500)
            }
        }
    }

    private fun pollNativeEvents() {
        if (!CovalNative.loaded) return
        val raw = CovalNative.nativePollEvents()
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return
        for (i in 0 until arr.length()) {
            val ev = arr.optJSONObject(i) ?: continue
            when (ev.optString("kind")) {
                "pairing_required" -> {
                    _pendingPairing.value = PendingPairingRequest(
                        fingerprint = ev.optString("fingerprint"),
                        deviceName = ev.optString("deviceName", "Windows PC"),
                        osName = ev.optString("osName", "Windows"),
                        sasCode = ev.optString("sasCode", "------"),
                    )
                }
                "peer_connected" -> {
                    _connectedPeerName.value = ev.optString("deviceName", "Windows PC")
                }
                "peer_disconnected" -> {
                    _connectedPeerName.value = null
                }
                "clipboard_received" -> {
                    val text = ev.optString("text")
                    if (text.isNotEmpty()) {
                        writeSystemClipboard(text)
                    }
                }
                "file_received" -> {
                    val filePath = ev.optString("filePath")
                    if (filePath.isNotEmpty()) {
                        MediaScannerConnection.scanFile(
                            applicationContext,
                            arrayOf(filePath),
                            null,
                            null,
                        )
                    }
                }
            }
        }
    }

    private fun writeSystemClipboard(text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText("Coval", text))
    }

    private fun acquireMulticastLock() {
        val wifi = applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager ?: return
        val lock = wifi.createMulticastLock("coval-mdns-lock").apply {
            setReferenceCounted(false)
            runCatching { acquire() }
        }
        multicastLock = lock
    }

    private fun releaseMulticastLock() {
        runCatching {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        }
        multicastLock = null
    }

    private fun startLanDiscoveryAndAdvertise() {
        val manager = getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return
        nsdManager = manager

        // Register self so Windows can discover this phone
        val fpPrefix = _localFingerprint.value.take(16).ifEmpty { "android-coval" }
        val localServiceName = "Coval-${Build.MODEL ?: "Android"}-${fpPrefix.take(6)}"
        val regInfo = NsdServiceInfo().apply {
            serviceName = localServiceName
            serviceType = "_coval._udp."
            port = _localPort.value
            setAttribute("ver", "1")
            setAttribute("fp", fpPrefix)
            setAttribute("device", Build.MODEL ?: "Android Device")
            setAttribute("os", "Android ${Build.VERSION.RELEASE}")
            setAttribute("tier", "1")
        }
        val regListener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) {}
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {}
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
        }
        registrationListener = regListener
        runCatching {
            manager.registerService(regInfo, NsdManager.PROTOCOL_DNS_SD, regListener)
        }

        // Serialized NSD resolve queue (Android throws FAILURE_ALREADY_ACTIVE on concurrent resolveService)
        val resolveQueue = ArrayDeque<NsdServiceInfo>()
        var resolving = false
        val resolveLock = Any()

        fun pumpNextResolve() {
            val next = synchronized(resolveLock) {
                if (resolving || resolveQueue.isEmpty()) return
                resolving = true
                resolveQueue.removeFirst()
            }
            @Suppress("DEPRECATION")
            manager.resolveService(
                next,
                object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                        synchronized(resolveLock) { resolving = false }
                        pumpNextResolve()
                    }
                    override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                        @Suppress("DEPRECATION")
                        val host = serviceInfo.host?.hostAddress
                        if (!host.isNullOrBlank() && !host.startsWith("fe80:") && host != "127.0.0.1") {
                            val entry = DiscoveredDesktopPeer(
                                serviceName = serviceInfo.serviceName,
                                host = host,
                                port = serviceInfo.port,
                                source = "mDNS",
                            )
                            _discoveredPeers.value = (_discoveredPeers.value + entry)
                                .distinctBy { "${it.host}:${it.port}" }
                        }
                        synchronized(resolveLock) { resolving = false }
                        pumpNextResolve()
                    }
                },
            )
        }

        // Browse for Windows peers
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(service: NsdServiceInfo) {
                if (service.serviceName == localServiceName) return
                synchronized(resolveLock) {
                    resolveQueue.addLast(service)
                }
                pumpNextResolve()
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
        discoveryListener?.let { runCatching { manager.stopServiceDiscovery(it) } }
        registrationListener?.let { runCatching { manager.unregisterService(it) } }
        discoveryListener = null
        registrationListener = null
    }

    private fun startBluetoothFallback() {
        val mgr = BluetoothFallbackManager(
            context = applicationContext,
            localBeaconProvider = {
                val ips = JSONArray().apply {
                    enumerateLocalIpv4s().forEach { put(it) }
                }
                JSONObject()
                    .put("type", "beacon")
                    .put("deviceName", Build.MODEL ?: "Android Device")
                    .put("osName", "Android ${Build.VERSION.RELEASE}")
                    .put("fingerprint", _localFingerprint.value)
                    .put("ips", ips)
                    .put("quicPort", _localPort.value)
            },
            onBeaconReceived = { beacon ->
                val primaryIp = beacon.ips.firstOrNull()
                val entry = DiscoveredDesktopPeer(
                    serviceName = beacon.deviceName,
                    host = primaryIp,
                    port = beacon.quicPort,
                    source = "蓝牙",
                )
                _discoveredPeers.value = (_discoveredPeers.value + entry)
                    .distinctBy { "${it.host}:${it.port}" }
            },
            onClipboardReceived = { text ->
                writeSystemClipboard(text)
            },
            onConnectionChanged = { connected ->
                _bluetoothConnected.value = connected
            },
        )
        mgr.start()
        bluetoothManager = mgr
    }

    private fun stopBluetoothFallback() {
        bluetoothManager?.stop()
        bluetoothManager = null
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

        @Volatile
        private var bluetoothManager: BluetoothFallbackManager? = null

        private val _running = MutableStateFlow(false)
        val running: StateFlow<Boolean> = _running.asStateFlow()

        private val _discoveredPeers = MutableStateFlow<List<DiscoveredDesktopPeer>>(emptyList())
        val discoveredPeers: StateFlow<List<DiscoveredDesktopPeer>> = _discoveredPeers.asStateFlow()

        private val _localPort = MutableStateFlow(47890)
        val localPort: StateFlow<Int> = _localPort.asStateFlow()

        private val _localFingerprint = MutableStateFlow("")
        val localFingerprint: StateFlow<String> = _localFingerprint.asStateFlow()

        private val _localIps = MutableStateFlow<List<String>>(emptyList())
        val localIps: StateFlow<List<String>> = _localIps.asStateFlow()

        private val _bluetoothConnected = MutableStateFlow(false)
        val bluetoothConnected: StateFlow<Boolean> = _bluetoothConnected.asStateFlow()

        private val _connectedPeerName = MutableStateFlow<String?>(null)
        val connectedPeerName: StateFlow<String?> = _connectedPeerName.asStateFlow()

        private val _pendingPairing = MutableStateFlow<PendingPairingRequest?>(null)
        val pendingPairing: StateFlow<PendingPairingRequest?> = _pendingPairing.asStateFlow()

        private val _lastError = MutableStateFlow<String?>(null)
        val lastError: StateFlow<String?> = _lastError.asStateFlow()

        private val _screenshotAutoSyncEnabled = MutableStateFlow(true)
        val screenshotAutoSyncEnabled: StateFlow<Boolean> = _screenshotAutoSyncEnabled.asStateFlow()

        private val _autoSyncedScreenshots = MutableStateFlow(0)
        val autoSyncedScreenshots: StateFlow<Int> = _autoSyncedScreenshots.asStateFlow()

        fun enumerateLocalIpv4s(): List<String> {
            return runCatching {
                NetworkInterface.getNetworkInterfaces()
                    ?.toList()
                    .orEmpty()
                    .filter { iface ->
                        val name = iface.name.lowercase()
                        iface.isUp &&
                            !iface.isLoopback &&
                            !name.startsWith("tun") &&
                            !name.startsWith("rmnet") &&
                            !name.startsWith("ccmni") &&
                            !name.startsWith("dummy")
                    }
                    .sortedBy { iface ->
                        val name = iface.name.lowercase()
                        when {
                            name.startsWith("wlan") -> 0
                            name.startsWith("ap") -> 1
                            name.startsWith("eth") -> 2
                            else -> 3
                        }
                    }
                    .flatMap { it.inetAddresses.toList() }
                    .filterIsInstance<Inet4Address>()
                    .filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                    .mapNotNull { it.hostAddress }
                    .distinct()
            }.getOrDefault(emptyList())
        }

        fun connectPeerCandidates(
            hosts: List<String>,
            port: Int,
            expectedFingerprint: String = "",
        ) {
            val cleaned = hosts.map { it.trim() }.filter { it.isNotEmpty() && it != "0.0.0.0" }.distinct()
            if (cleaned.isEmpty()) return
            if (!CovalNative.loaded) {
                _lastError.value = "原生 QUIC 核心未加载"
                return
            }
            _lastError.value = null
            val localPrefixes = enumerateLocalIpv4s().mapNotNull { ip ->
                val parts = ip.split(".")
                if (parts.size == 4) "${parts[0]}.${parts[1]}.${parts[2]}." else null
            }
            val sorted = cleaned.sortedBy { candidate ->
                if (localPrefixes.any { candidate.startsWith(it) }) 0 else 1
            }
            Thread {
                val resJson = CovalNative.nativeConnectAny(
                    JSONArray(sorted).toString(),
                    port,
                    expectedFingerprint,
                )
                val obj = runCatching { JSONObject(resJson) }.getOrNull()
                if (obj?.optBoolean("ok", false) == true) {
                    _connectedPeerName.value = obj.optString("deviceName", "Windows PC")
                    if (obj.optBoolean("requiresConfirmation", false)) {
                        _pendingPairing.value = PendingPairingRequest(
                            fingerprint = obj.optString("fingerprint"),
                            deviceName = obj.optString("deviceName", "Windows PC"),
                            osName = obj.optString("osName", "Windows"),
                            sasCode = obj.optString("sasCode", "------"),
                        )
                    }
                } else {
                    _lastError.value = obj?.optString("error") ?: "连接失败（请确认同一热点/Wi-Fi 及电脑防火墙放行 UDP $port）"
                }
            }.start()
        }

        fun connectPeer(host: String, port: Int, expectedFingerprint: String = "") {
            if (!CovalNative.loaded) {
                _lastError.value = "原生 QUIC 核心未加载"
                return
            }
            _lastError.value = null
            Thread {
                val resJson = CovalNative.nativeConnectPeer(host, port, expectedFingerprint)
                val obj = runCatching { JSONObject(resJson) }.getOrNull()
                if (obj?.optBoolean("ok", false) == true) {
                    _connectedPeerName.value = obj.optString("deviceName", "Windows PC")
                    if (obj.optBoolean("requiresConfirmation", false)) {
                        _pendingPairing.value = PendingPairingRequest(
                            fingerprint = obj.optString("fingerprint"),
                            deviceName = obj.optString("deviceName", "Windows PC"),
                            osName = obj.optString("osName", "Windows"),
                            sasCode = obj.optString("sasCode", "------"),
                        )
                    }
                } else {
                    _lastError.value = obj?.optString("error") ?: "连接失败"
                }
            }.start()
        }

        fun approvePairing(fingerprint: String) {
            if (CovalNative.loaded) {
                CovalNative.nativeApprovePairing(fingerprint)
            }
            _pendingPairing.value = null
        }

        fun rejectPairing(fingerprint: String) {
            if (CovalNative.loaded) {
                CovalNative.nativeRejectPairing(fingerprint)
            }
            _pendingPairing.value = null
        }

        fun sendClipboard(text: String) {
            if (text.isBlank()) return
            Thread {
                val sentQuic = CovalNative.loaded && CovalNative.nativeSendClipboard(text)
                if (!sentQuic) {
                    bluetoothManager?.sendClipboard(text)
                }
            }.start()
        }

        fun sendFileUri(context: Context, uri: Uri) {
            if (!CovalNative.loaded) return
            Thread {
                val name = queryDisplayName(context, uri) ?: "shared_file.bin"
                val tmp = File(context.cacheDir, "upload_${System.currentTimeMillis()}_$name")
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { input ->
                        tmp.outputStream().use { output -> input.copyTo(output) }
                    }
                    CovalNative.nativeSendFile(tmp.absolutePath, name)
                }
                runCatching { tmp.delete() }
            }.start()
        }

        private fun queryDisplayName(context: Context, uri: Uri): String? {
            return runCatching {
                context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0 && cursor.moveToFirst()) cursor.getString(idx) else null
                }
            }.getOrNull()
        }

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
