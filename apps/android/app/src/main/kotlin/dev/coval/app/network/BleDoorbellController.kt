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
                if (isP2pReq) {
                    WifiDirectLinkManager.invalidateCache()
                    Thread({ WifiDirectLinkManager.ensureGroupOwnerBlocking(context, blackBox = blackBox) }, "CovalP2pGo").apply { isDaemon = true; start() }
                }
                dev.coval.app.security.AndroidTrustStore.loadAll(context).forEach { p ->
                    val hasLan = dev.coval.app.service.UsbHandshakeRunner.hasActiveClient(p.deviceId) ||
                        dev.coval.app.service.AndroidPeerServer.hasActiveInbound(p.deviceId)
                    if (!hasLan) WanAutoDialCoordinator.pollIncomingOfferAsync(context, p.deviceId)
                }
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
                val payload = WifiDirectLinkManager.currentCredentials()?.encodeBlePayload() ?: ByteArray(0)
                val slice = if (offset in 0..payload.size) payload.copyOfRange(offset, payload.size) else ByteArray(0)
                runCatching { gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice) }
            } else {
                runCatching { gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null) }
            }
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
