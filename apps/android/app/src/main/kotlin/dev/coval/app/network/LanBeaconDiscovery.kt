package dev.coval.app.network

import android.os.Build
import android.os.SystemClock
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.core.session.BlackBoxLogger
import dev.coval.core.session.PowerAdaptivePolicy
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

data class DiscoveredPeer(
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val hostAddress: String,
    val controlPort: Int,
    val powerScore: Int,
    val lastSeenMonoMs: Long
)

data class PendingSasPrompt(
    val peerDeviceId: String,
    val peerName: String,
    val platform: String,
    val hostAddress: String,
    val controlPort: Int,
    val sasCode: String,
    val pairSecretHex: String = ""
)

object LivePeerRegistry {
    private val peers = ConcurrentHashMap<String, DiscoveredPeer>()
    private val connectedIds = ConcurrentHashMap.newKeySet<String>()
    private val peerLinkKinds = ConcurrentHashMap<String, String>()
    private val listeners = CopyOnWriteArrayList<(List<DiscoveredPeer>) -> Unit>()

    @Volatile
    var lastPairingStatus: String = ""
        private set

    @Volatile
    var pendingSas: PendingSasPrompt? = null
        private set

    @Volatile
    var strangerDiscoveryActive: Boolean = false
        private set

    @Volatile
    var appForegroundActive: Boolean = false
        private set

    @Volatile
    internal var onBeaconModeChanged: (() -> Unit)? = null

    @Volatile
    internal var onAppForegrounded: (() -> Unit)? = null

    fun setStrangerDiscoveryActive(active: Boolean) {
        strangerDiscoveryActive = active
        onBeaconModeChanged?.invoke()
        notifyChanged()
    }

    fun setAppForegroundActive(active: Boolean) {
        if (appForegroundActive == active) return
        appForegroundActive = active
        onBeaconModeChanged?.invoke()
        if (active) onAppForegrounded?.invoke()
    }

    fun onPeerDiscovered(peer: DiscoveredPeer) {
        peers[peer.deviceId] = peer
        notifyChanged()
    }

    fun markConnected(deviceId: String, status: String, linkKind: String = "Wi-Fi") {
        connectedIds.add(deviceId)
        peerLinkKinds[deviceId] = linkKind
        lastPairingStatus = status
        if (pendingSas?.peerDeviceId == deviceId && !dev.coval.app.service.AndroidSasCoordinator.hasPending(deviceId)) {
            pendingSas = null
        }
        notifyChanged()
    }

    fun markDisconnected(deviceId: String) {
        connectedIds.remove(deviceId)
        peerLinkKinds.remove(deviceId)
        WanAutoDialCoordinator.notifyStateChanged()
        notifyChanged()
    }

    fun connectedSnapshot(): Set<String> = connectedIds.toSet()
    fun linkKindSnapshot(): Map<String, String> = peerLinkKinds.toMap()

    fun showSasPrompt(prompt: PendingSasPrompt) {
        pendingSas = prompt
        notifyChanged()
    }

    fun updatePairingState(status: String) {
        lastPairingStatus = status
        notifyChanged()
    }

    fun clearSasPrompt() {
        pendingSas = null
        notifyChanged()
    }

    fun snapshot(): List<DiscoveredPeer> {
        val now = SystemClock.elapsedRealtime()
        peers.entries.removeIf { now - it.value.lastSeenMonoMs > 30_000L }
        return peers.values.sortedBy { it.deviceId }
    }

    fun addListener(listener: (List<DiscoveredPeer>) -> Unit) {
        listeners.add(listener)
    }

    fun removeListener(listener: (List<DiscoveredPeer>) -> Unit) {
        listeners.remove(listener)
    }

    private fun notifyChanged() {
        val snap = snapshot()
        listeners.forEach { it(snap) }
    }
}

class LanBeaconScanner(
    private val blackBox: BlackBoxLogger,
    private val beaconPort: Int = DEFAULT_BEACON_PORT
) {
    companion object {
        const val DEFAULT_BEACON_PORT = 47821
    }

    private val running = AtomicBoolean(false)
    private var socket: DatagramSocket? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val localId = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrDefault("")

        Thread({
            runCatching {
                val sock = DatagramSocket(null).apply {
                    reuseAddress = true
                    broadcast = true
                    bind(InetSocketAddress(beaconPort))
                }
                socket = sock
                LivePeerRegistry.onBeaconModeChanged = { wakeReceiveLoop() }
                val buf = ByteArray(2048)
                var lastBroadcastMono = 0L
                var currentTimeout = -1

                while (running.get()) {
                    val desiredTimeout = PowerAdaptivePolicy.lanBeaconSoTimeoutMs(
                        LivePeerRegistry.strangerDiscoveryActive,
                        LivePeerRegistry.appForegroundActive
                    )
                    if (desiredTimeout != currentTimeout) {
                        sock.soTimeout = desiredTimeout
                        currentTimeout = desiredTimeout
                    }
                    val now = SystemClock.elapsedRealtime()
                    val connected = LivePeerRegistry.connectedSnapshot()
                    val hasDisconnectedTrusted = AndroidTrustStore.cachedSnapshot().any { it.deviceId !in connected }
                    if (localId.length == 64 &&
                        PowerAdaptivePolicy.shouldBroadcastLanBeacon(
                            LivePeerRegistry.strangerDiscoveryActive,
                            LivePeerRegistry.appForegroundActive,
                            hasDisconnectedTrusted,
                            dev.coval.app.service.LinkForegroundService.isDeepStandby
                        ) &&
                        now - lastBroadcastMono >= 2_500L
                    ) {
                        lastBroadcastMono = now
                        sendLocalBeacon(sock, localId)
                    }
                    try {
                        val packet = DatagramPacket(buf, buf.size)
                        sock.receive(packet)
                        if (packet.length <= 1) continue
                        val json = String(packet.data, 0, packet.length, StandardCharsets.UTF_8)
                        val obj = JSONObject(json)
                        if (obj.optInt("v") != 5) continue
                        val peerId = obj.optString("deviceId", "")
                        if (peerId.length != 64 || peerId == localId) continue
                        val peer = DiscoveredPeer(
                            deviceId = peerId,
                            deviceName = obj.optString("deviceName", "附近设备"),
                            platform = obj.optString("platform", "unknown"),
                            hostAddress = packet.address.hostAddress ?: continue,
                            controlPort = obj.optInt("controlPort", 47820),
                            powerScore = obj.optInt("powerScore", 50),
                            lastSeenMonoMs = SystemClock.elapsedRealtime()
                        )
                        LivePeerRegistry.onPeerDiscovered(peer)
                    } catch (_: java.net.SocketTimeoutException) {
                        // Periodic receive timeout for clean loop check & beacon broadcast.
                    } catch (_: Exception) {
                        // Ignore malformed UDP datagrams.
                    }
                }
            }.onFailure { err ->
                blackBox.log(
                    SystemClock.elapsedRealtime(),
                    "warn",
                    "transport",
                    "lan_beacon_error",
                    errorCode = err.javaClass.simpleName
                )
            }
        }, "coval-lan-beacon").start()
    }

    fun stop() {
        running.set(false)
        LivePeerRegistry.onBeaconModeChanged = null
        runCatching { socket?.close() }
        socket = null
    }

    private fun wakeReceiveLoop() {
        Thread({
            runCatching {
                DatagramSocket().use { tmp ->
                    tmp.send(DatagramPacket(byteArrayOf(0), 1, InetAddress.getByName("127.0.0.1"), beaconPort))
                }
            }
        }, "coval-beacon-wake").apply { isDaemon = true; start() }
    }

    private fun sendLocalBeacon(sock: DatagramSocket, localDeviceId: String) {
        val payload = JSONObject().apply {
            put("v", 5)
            put("deviceId", localDeviceId)
            put("deviceName", dev.coval.app.security.AndroidDeviceInfo.getDeviceName())
            put("platform", dev.coval.app.security.AndroidDeviceInfo.getPlatformTag())
            put("controlPort", 47820)
            put("powerScore", 60)
        }.toString().toByteArray(StandardCharsets.UTF_8)

        val targets = LinkedHashSet<InetAddress>()
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                val name = iface.name.lowercase()
                if (!iface.isUp || iface.isLoopback ||
                    name.startsWith("tun") || name.startsWith("ccmni") ||
                    name.startsWith("rmnet") || name.startsWith("vgate") ||
                    name.startsWith("dummy")
                ) continue
                for (ia in iface.interfaceAddresses) {
                    val addr = ia.address
                    val brd = ia.broadcast
                    if (addr is Inet4Address && !addr.isLoopbackAddress && brd != null) {
                        targets.add(brd)
                    }
                }
            }
        }
        runCatching { targets.add(InetAddress.getByName("255.255.255.255")) }
        for (dest in targets) {
            runCatching { sock.send(DatagramPacket(payload, payload.size, dest, beaconPort)) }
        }
    }
}
