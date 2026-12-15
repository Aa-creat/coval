package dev.coval.app.transport

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

data class BtPeerBeacon(
    val deviceName: String,
    val osName: String,
    val fingerprint: String,
    val ips: List<String>,
    val quicPort: Int,
)

class BluetoothFallbackManager(
    private val context: Context,
    private val localBeaconProvider: () -> JSONObject,
    private val onBeaconReceived: (BtPeerBeacon) -> Unit,
    private val onClipboardReceived: (String) -> Unit,
    private val onConnectionChanged: (Boolean) -> Unit,
) {
    companion object {
        val COVAL_UUID: UUID = UUID.fromString("b82ab3fc-1595-4f6a-80f0-fe094cc218f9")
    }

    private val running = AtomicBoolean(false)
    private var serverSocket: BluetoothServerSocket? = null
    @Volatile
    private var activeWriter: OutputStreamWriter? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        if (!hasBluetoothPermission()) return

        Thread({ runServerLoop() }, "coval-bt-server").start()
        Thread({ runClientLoop() }, "coval-bt-client").start()
    }

    fun stop() {
        running.set(false)
        runCatching { serverSocket?.close() }
        serverSocket = null
        activeWriter = null
        onConnectionChanged(false)
    }

    fun sendClipboard(text: String): Boolean {
        val writer = activeWriter ?: return false
        return runCatching {
            val obj = JSONObject()
                .put("type", "clipboard")
                .put("text", text)
            synchronized(writer) {
                writer.write(obj.toString() + "\n")
                writer.flush()
            }
            true
        }.getOrDefault(false)
    }

    private fun hasBluetoothPermission(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    private fun adapter(): BluetoothAdapter? {
        val mgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        return mgr?.adapter
    }

    @SuppressLint("MissingPermission")
    private fun runServerLoop() {
        val bt = adapter() ?: return
        while (running.get()) {
            runCatching {
                val srv = bt.listenUsingRfcommWithServiceRecord("Coval", COVAL_UUID)
                serverSocket = srv
                val sock = srv.accept()
                runCatching { srv.close() }
                if (sock != null) {
                    handleSocket(sock)
                }
            }
            if (running.get()) {
                Thread.sleep(2000)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun runClientLoop() {
        val bt = adapter() ?: return
        while (running.get()) {
            if (activeWriter == null && bt.isEnabled) {
                val bonded = runCatching { bt.bondedDevices }.getOrNull().orEmpty()
                for (dev in bonded) {
                    if (!running.get() || activeWriter != null) break
                    runCatching {
                        val sock = dev.createRfcommSocketToServiceRecord(COVAL_UUID)
                        sock.connect()
                        handleSocket(sock)
                    }
                }
            }
            Thread.sleep(6000)
        }
    }

    private fun handleSocket(socket: BluetoothSocket) {
        onConnectionChanged(true)
        val writer = OutputStreamWriter(socket.outputStream, Charsets.UTF_8)
        activeWriter = writer
        runCatching {
            val beacon = localBeaconProvider()
            synchronized(writer) {
                writer.write(beacon.toString() + "\n")
                writer.flush()
            }
            val reader = BufferedReader(InputStreamReader(socket.inputStream, Charsets.UTF_8))
            while (running.get()) {
                val line = reader.readLine() ?: break
                val obj = runCatching { JSONObject(line) }.getOrNull() ?: continue
                when (obj.optString("type")) {
                    "beacon" -> {
                        val ipsArr = obj.optJSONArray("ips") ?: JSONArray()
                        val ips = (0 until ipsArr.length()).mapNotNull { ipsArr.optString(it).takeIf { s -> s.isNotEmpty() } }
                        onBeaconReceived(
                            BtPeerBeacon(
                                deviceName = obj.optString("deviceName", "Windows PC"),
                                osName = obj.optString("osName", "Windows"),
                                fingerprint = obj.optString("fingerprint"),
                                ips = ips,
                                quicPort = obj.optInt("quicPort", 47890),
                            ),
                        )
                    }
                    "clipboard" -> {
                        val txt = obj.optString("text")
                        if (txt.isNotEmpty()) {
                            onClipboardReceived(txt)
                        }
                    }
                }
            }
        }
        activeWriter = null
        onConnectionChanged(false)
        runCatching { socket.close() }
    }
}
