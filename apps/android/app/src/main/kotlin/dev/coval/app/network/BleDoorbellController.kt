package dev.coval.app.network

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.ParcelUuid
import android.os.SystemClock
import androidx.core.content.ContextCompat
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.core.session.BlackBoxLogger
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Phase 1 BLE GATT Doorbell (Peripheral Advertiser + GATT Server).
 * Allows paired PCs to hardware-wake the phone over BLE and keeps the connectedDevice
 * foreground service recognized as active Bluetooth peripheral on strict OEM ROMs.
 */
class BleDoorbellController(
    private val context: Context,
    private val blackBox: BlackBoxLogger,
    private val onWakeInviteReceived: (ByteArray) -> Unit
) {
    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("0000c0fa-0000-1000-8000-00805f9b34fb")
        val WAKE_CHAR_UUID: UUID = UUID.fromString("0000c0fb-0000-1000-8000-00805f9b34fb")
        val P2P_CRED_CHAR_UUID: UUID = UUID.fromString("0000c0fc-0000-1000-8000-00805f9b34fb")
        private const val BLE_AUTH_TTL_MS = 30_000L
        private const val WAKE_TIMESTAMP_WINDOW_SEC = 60L
        private const val WAKE_REPLAY_TTL_MS = 120_000L
        private const val MAX_REPLAY_CACHE_SIZE = 256
    }

    private var advertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    @Volatile
    private var isAdvertising = false
    @Volatile
    private var isLowPowerAdv = false
    private val isStarting = AtomicBoolean(false)
    private var receiverRegistered = false

    private val btStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
            if (state == BluetoothAdapter.STATE_ON) {
                startIfPermitted()
            } else if (state == BluetoothAdapter.STATE_TURNING_OFF || state == BluetoothAdapter.STATE_OFF) {
                stopInternal()
            }
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            isStarting.set(false)
            isAdvertising = true
            blackBox.log(SystemClock.elapsedRealtime(), "info", "transport", "ble_doorbell_advertising")
        }

        override fun onStartFailure(errorCode: Int) {
            isStarting.set(false)
            if (errorCode == ADVERTISE_FAILED_ALREADY_STARTED) {
                isAdvertising = true
                return
            }
            isAdvertising = false
            blackBox.log(
                SystemClock.elapsedRealtime(),
                "warn",
                "transport",
                "ble_doorbell_adv_failed",
                errorCode = "BLE_$errorCode"
            )
        }
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            val event = if (newState == android.bluetooth.BluetoothProfile.STATE_CONNECTED) {
                "ble_gatt_client_connected"
            } else {
                authenticatedBlePeers.remove(device.address)
                "ble_gatt_client_disconnected"
            }
            blackBox.log(
                SystemClock.elapsedRealtime(),
                "info",
                "transport",
                event,
                details = mapOf("status" to status.toString())
            )
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?
        ) {
            if (responseNeeded) {
                runCatching { gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, null) }
            }
            if (characteristic.uuid == WAKE_CHAR_UUID && value != null && value.isNotEmpty()) {
                val isHelloProbe = value.size == 4 && value[0] == 0x43.toByte() && value[1] == 0x56.toByte() && value[2] == 0x35.toByte() && value[3] == 0x01.toByte()
                val isP2pReq = value.size >= 4 && value[0] == 'P'.code.toByte() && value[1] == '2'.code.toByte() && value[2] == 'P'.code.toByte() && value[3] == '!'.code.toByte()
                blackBox.log(
                    SystemClock.elapsedRealtime(),
                    "info",
                    "transport",
                    when {
                        isHelloProbe -> "ble_doorbell_hello_probe"
                        isP2pReq -> "ble_p2p_direct_requested"
                        else -> "ble_doorbell_wake_received"
                    },
                    details = mapOf("bytes" to value.size.toString())
                )
                if (isHelloProbe) return
                val trustedPeers = dev.coval.app.security.AndroidTrustStore.loadAll(context)
                val authenticatedPeer = verifySignedBleWake(trustedPeers, value)
                if (authenticatedPeer == null) {
                    blackBox.log(SystemClock.elapsedRealtime(), "warn", "transport", "ble_doorbell_unauthenticated_rejected", details = mapOf("bytes" to value.size.toString()))
                    return
                }
                authenticatedBlePeers[device.address] = authenticatedPeer.deviceId to SystemClock.elapsedRealtime()
                if (isP2pReq) {
                    WifiDirectLinkManager.invalidateCache()
                    Thread({ WifiDirectLinkManager.ensureGroupOwnerBlocking(context, blackBox = blackBox) }, "CovalP2pGo").apply { isDaemon = true; start() }
                }
                val hasLan = dev.coval.app.service.UsbHandshakeRunner.hasActiveClient(authenticatedPeer.deviceId) ||
                    dev.coval.app.service.AndroidPeerServer.hasActiveInbound(authenticatedPeer.deviceId)
                if (!hasLan) WanAutoDialCoordinator.pollIncomingOfferAsync(context, authenticatedPeer.deviceId)
                onWakeInviteReceived(value)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic
        ) {
            if (characteristic.uuid == P2P_CRED_CHAR_UUID) {
                val nowMono = SystemClock.elapsedRealtime()
                val auth = authenticatedBlePeers[device.address]
                val peerId = if (auth != null && nowMono - auth.second <= BLE_AUTH_TTL_MS) auth.first else {
                    authenticatedBlePeers.remove(device.address)
                    null
                }
                val plain = if (peerId != null) WifiDirectLinkManager.currentCredentials()?.encodeBlePayload() else null
                val payload = if (peerId != null && plain != null && plain.isNotEmpty()) {
                    val myId = dev.coval.app.security.AndroidIdentityStore.loadOrCreate().deviceId
                    val pairKey = WanAutoDialCoordinator.derivePairKey32OrNull(myId, peerId, context)
                    if (pairKey != null) runCatching { encryptBleCreds(pairKey, plain) }.getOrDefault(ByteArray(0)) else ByteArray(0)
                } else ByteArray(0)
                val slice = if (offset in 0..payload.size) payload.copyOfRange(offset, payload.size) else ByteArray(0)
                if (payload.isNotEmpty() && offset + slice.size >= payload.size) {
                    authenticatedBlePeers.remove(device.address)
                }
                runCatching { gattServer?.sendResponse(device, requestId, if (payload.isNotEmpty()) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_INSUFFICIENT_AUTHENTICATION, offset, slice) }
            } else {
                runCatching { gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null) }
            }
        }
    }

    private val authenticatedBlePeers = ConcurrentHashMap<String, Pair<String, Long>>()
    private val replayLock = Any()
    private val recentWakeTags = LinkedHashMap<String, Long>(64, 0.75f, false)

    private fun verifySignedBleWake(trustedPeers: List<dev.coval.app.security.TrustedPeer>, payload: ByteArray): dev.coval.app.security.TrustedPeer? {
        // Wire format: [4B magic][8B peerIdPrefix][8B BE epochSec][...][16B HMAC-SHA256]
        if (payload.size < 36) return null
        val tsSec = java.nio.ByteBuffer.wrap(payload, 12, 8).order(java.nio.ByteOrder.BIG_ENDIAN).long
        val nowSec = System.currentTimeMillis() / 1000L
        if (kotlin.math.abs(nowSec - tsSec) > WAKE_TIMESTAMP_WINDOW_SEC) return null
        val myId = dev.coval.app.security.AndroidIdentityStore.loadOrCreate().deviceId
        val prefixHex = payload.copyOfRange(4, 12).joinToString("") { "%02x".format(it) }
        val peer = trustedPeers.firstOrNull { it.deviceId.startsWith(prefixHex, ignoreCase = true) } ?: return null
        val key = WanAutoDialCoordinator.derivePairKey32OrNull(myId, peer.deviceId, context) ?: return null
        val mac = javax.crypto.Mac.getInstance("HmacSHA256").apply {
            init(javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"))
            update(payload, 0, payload.size - 16)
        }.doFinal()
        var diff = 0
        for (i in 0 until 16) diff = diff or (mac[i].toInt() xor payload[payload.size - 16 + i].toInt())
        if (diff != 0) return null
        val tagHex = payload.copyOfRange(payload.size - 16, payload.size).joinToString("") { "%02x".format(it) }
        val nowMono = SystemClock.elapsedRealtime()
        synchronized(replayLock) {
            recentWakeTags.entries.removeIf { nowMono - it.value > WAKE_REPLAY_TTL_MS }
            if (recentWakeTags.containsKey(tagHex)) return null
            recentWakeTags[tagHex] = nowMono
            while (recentWakeTags.size > MAX_REPLAY_CACHE_SIZE) {
                val eldest = recentWakeTags.entries.iterator().next().key
                recentWakeTags.remove(eldest)
            }
        }
        return peer
    }

    private fun encryptBleCreds(key32: ByteArray, plain: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { java.security.SecureRandom().nextBytes(it) }
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key32, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
            updateAAD("coval-ble-p2p-v5".toByteArray(Charsets.UTF_8))
        }
        val ct = cipher.doFinal(plain)
        return ByteArray(nonce.size + ct.size).apply {
            System.arraycopy(nonce, 0, this, 0, nonce.size)
            System.arraycopy(ct, 0, this, nonce.size, ct.size)
        }
    }

    fun startIfPermitted() {
        if (!receiverRegistered) {
            runCatching {
                ContextCompat.registerReceiver(
                    context,
                    btStateReceiver,
                    IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
                    ContextCompat.RECEIVER_NOT_EXPORTED
                )
                receiverRegistered = true
            }
        }
        if (!hasBlePermissions()) return
        startInternal()
    }

    fun refreshAdvertisingIfPermitted(lowPower: Boolean = isLowPowerAdv) {
        if (!hasBlePermissions()) return
        if (isAdvertising && isLowPowerAdv == lowPower) return
        isLowPowerAdv = lowPower
        runCatching { advertiser?.stopAdvertising(advertiseCallback) }
        isAdvertising = false
        isStarting.set(false)
        startInternal(lowPower)
    }

    fun stop() {
        stopInternal()
        if (receiverRegistered) {
            runCatching { context.unregisterReceiver(btStateReceiver) }
            receiverRegistered = false
        }
    }

    private fun hasBlePermissions(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return true
        val adv = ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_ADVERTISE)
        val conn = ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT)
        return adv == PackageManager.PERMISSION_GRANTED && conn == PackageManager.PERMISSION_GRANTED
    }

    @SuppressLint("MissingPermission")
    private fun startInternal(lowPower: Boolean = isLowPowerAdv) {
        val btMgr = context.getSystemService(BluetoothManager::class.java) ?: return
        val adapter = btMgr.adapter ?: return
        if (!adapter.isEnabled) return

        if (gattServer == null) {
            runCatching {
                val server = btMgr.openGattServer(context, gattCallback)
                val service = BluetoothGattService(SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
                val wakeChar = BluetoothGattCharacteristic(
                    WAKE_CHAR_UUID,
                    BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                    BluetoothGattCharacteristic.PERMISSION_WRITE
                )
                val p2pChar = BluetoothGattCharacteristic(
                    P2P_CRED_CHAR_UUID,
                    BluetoothGattCharacteristic.PROPERTY_READ,
                    BluetoothGattCharacteristic.PERMISSION_READ
                )
                service.addCharacteristic(wakeChar)
                service.addCharacteristic(p2pChar)
                server?.addService(service)
                gattServer = server
            }
        }

        if (!isAdvertising && isStarting.compareAndSet(false, true)) {
            val adv = adapter.bluetoothLeAdvertiser
            if (adv == null) {
                isStarting.set(false)
                return
            }
            advertiser = adv
            val shortTag = runCatching {
                AndroidIdentityStore.loadOrCreate().spkiFingerprint.copyOf(8)
            }.getOrElse { ByteArray(8) }

            val advMode = if (lowPower) AdvertiseSettings.ADVERTISE_MODE_LOW_POWER else AdvertiseSettings.ADVERTISE_MODE_BALANCED
            val txPower = if (lowPower) AdvertiseSettings.ADVERTISE_TX_POWER_LOW else AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM
            val settings = AdvertiseSettings.Builder()
                .setAdvertiseMode(advMode)
                .setTxPowerLevel(txPower)
                .setConnectable(true)
                .setTimeout(0)
                .build()

            val data = AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .addServiceUuid(ParcelUuid(SERVICE_UUID))
                .addServiceData(ParcelUuid(SERVICE_UUID), shortTag)
                .build()

            runCatching { adv.startAdvertising(settings, data, advertiseCallback) }
                .onFailure { isStarting.set(false) }
        }
    }

    @SuppressLint("MissingPermission")
    private fun stopInternal() {
        isStarting.set(false)
        if (isAdvertising) {
            runCatching { advertiser?.stopAdvertising(advertiseCallback) }
            isAdvertising = false
        }
        runCatching { gattServer?.close() }
        gattServer = null
        advertiser = null
    }
}
