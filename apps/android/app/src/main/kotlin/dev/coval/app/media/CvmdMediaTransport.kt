package dev.coval.app.media

import android.content.Context
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.core.transport.CvdtProtocol
import dev.coval.core.transport.LanTlsClient
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean

data class CvmdVideoFrame(
    val peerId: String,
    val flags: Int,
    val width: Int,
    val height: Int,
    val captureMonoUs: Long,
    val payload: ByteArray
)

/**
 * Same-port "CVMD" binary video stream transport over mTLS (port 47820).
 * Enables instant real-time H.264 screen casting between Android<->Windows and Android<->Android
 * over the already-authenticated LAN/USB port without needing extra firewall rules.
 */
object CvmdMediaTransport {
    private val MAGIC = byteArrayOf('C'.code.toByte(), 'V'.code.toByte(), 'M'.code.toByte(), 'D'.code.toByte())
    private const val MAX_FRAME_BYTES = 4 * 1024 * 1024

    private val frameListeners = CopyOnWriteArrayList<(CvmdVideoFrame) -> Unit>()
    private val sendQueue = LinkedBlockingQueue<CvmdVideoFrame>(12)
    private val senderRunning = AtomicBoolean(false)
    @Volatile private var senderThread: Thread? = null
    @Volatile private var targetPeerId: String? = null
    @Volatile private var incomingPeerId: String? = null

    fun addFrameListener(listener: (CvmdVideoFrame) -> Unit) {
        frameListeners.addIfAbsent(listener)
    }

    fun removeFrameListener(listener: (CvmdVideoFrame) -> Unit) {
        frameListeners.remove(listener)
    }

    fun getIncomingPeerId(): String? = incomingPeerId

    fun startOutbound(context: Context, peerId: String) {
        stopOutbound()
        val live = dev.coval.app.network.LivePeerRegistry.snapshot().firstOrNull { it.deviceId == peerId }
        val trusted = AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == peerId }
        val host = live?.hostAddress?.takeIf { it.isNotBlank() } ?: trusted?.lastHostAddress.orEmpty()
        val port = (live?.controlPort?.takeIf { it > 0 } ?: trusted?.controlPort?.takeIf { it > 0 } ?: 47820)
        if (host.isBlank()) return
        targetPeerId = peerId
        sendQueue.clear()
        if (!senderRunning.compareAndSet(false, true)) return

        senderThread = Thread({
            var client: LanTlsClient? = null
            var dos: DataOutputStream? = null
            try {
                val identity = AndroidIdentityStore.loadOrCreate()
                client = LanTlsClient.connect(host, port, identity.keyManagers, timeoutMs = 5_000)
                client.setReadTimeout(0)
                dos = DataOutputStream(client.rawOutputStream)
                dos.write(MAGIC)
                dos.flush()

                while (senderRunning.get()) {
                    val frame = sendQueue.take()
                    if (!senderRunning.get()) break
                    dos.writeInt(frame.payload.size)
                    dos.writeByte(frame.flags)
                    dos.writeShort(frame.width.coerceIn(0, 65535))
                    dos.writeShort(frame.height.coerceIn(0, 65535))
                    dos.writeLong(frame.captureMonoUs)
                    if (frame.payload.isNotEmpty()) {
                        dos.write(frame.payload)
                    }
                    dos.flush()
                }
            } catch (_: Throwable) {
            } finally {
                runCatching { dos?.close() }
                runCatching { client?.close() }
                senderRunning.set(false)
            }
        }, "CovalCvmdSend").apply { isDaemon = true; start() }
    }

    fun enqueueFrame(peerId: String, flags: Int, width: Int, height: Int, captureMonoUs: Long, payload: ByteArray) {
        if (!senderRunning.get() || targetPeerId != peerId) return
        val frame = CvmdVideoFrame(peerId, flags, width, height, captureMonoUs, payload)
        if (!sendQueue.offer(frame)) {
            // Drop oldest non-CSD frame when congested to preserve low latency.
            val dropped = sendQueue.peek()
            if (dropped != null && (dropped.flags and 0x02) == 0) {
                sendQueue.poll()
                sendQueue.offer(frame)
            }
        }
    }

    fun stopOutbound() {
        senderRunning.set(false)
        targetPeerId = null
        sendQueue.clear()
        senderThread?.interrupt()
        senderThread = null
    }

    fun handleIncomingStream(peerId: String, input: InputStream) {
        incomingPeerId = peerId
        val dis = DataInputStream(input)
        try {
            while (true) {
                val len = dis.readInt()
                if (len < 0 || len > MAX_FRAME_BYTES) break
                val flags = dis.readUnsignedByte()
                val width = dis.readUnsignedShort()
                val height = dis.readUnsignedShort()
                val captureUs = dis.readLong()
                val payload = if (len > 0) ByteArray(len) else ByteArray(0)
                if (len > 0 && !CvdtProtocol.readExact(dis, payload)) break
                val frame = CvmdVideoFrame(peerId, flags, width, height, captureUs, payload)
                frameListeners.forEach { runCatching { it(frame) } }
            }
        } catch (_: Throwable) {
        } finally {
            if (incomingPeerId == peerId) incomingPeerId = null
        }
    }
}
