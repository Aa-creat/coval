package dev.coval.app.media

import android.content.Context
import dev.coval.app.ScreenCastWindowActivity
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.core.media.MediaFragmentFlags
import dev.coval.core.transport.CvdtProtocol
import dev.coval.core.transport.LanTlsClient
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap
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
    const val FLAG_AUDIO_PCM = 0x80
    const val FLAG_VIRTUAL_CAM_NV12 = 0x40
    const val FLAG_VIRTUAL_MIC_PCM = 0x04
    const val OWNER_SCREEN_CAST = "screen_cast"
    const val OWNER_VIRTUAL_CAM = "virtual_cam"
    const val OWNER_ALL = "all"

    fun isAudioFrame(flags: Int): Boolean = (flags and FLAG_AUDIO_PCM) != 0

    fun isVirtualCamOrMic(flags: Int): Boolean =
        (flags and (FLAG_VIRTUAL_CAM_NV12 or FLAG_VIRTUAL_MIC_PCM)) != 0

    private val frameListeners = CopyOnWriteArrayList<(CvmdVideoFrame) -> Unit>()
    private val audioListeners = CopyOnWriteArrayList<(CvmdVideoFrame) -> Unit>()
    private val lastCsdByPeer = ConcurrentHashMap<String, CvmdVideoFrame>()
    private val lastIdrByPeer = ConcurrentHashMap<String, CvmdVideoFrame>()
    private val _activeIncomingPeers = MutableStateFlow<Set<String>>(emptySet())
    val activeIncomingPeers: StateFlow<Set<String>> = _activeIncomingPeers.asStateFlow()
    private val sendQueue = LinkedBlockingQueue<CvmdVideoFrame>(64)
    private val outboundLock = Any()
    private val outboundOwners = ConcurrentHashMap.newKeySet<String>()
    private val senderRunning = AtomicBoolean(false)
    private val outboundSessionSeq = java.util.concurrent.atomic.AtomicLong(0L)
    @Volatile private var senderThread: Thread? = null
    @Volatile private var targetPeerId: String? = null
    @Volatile private var incomingPeerId: String? = null

    fun addFrameListener(listener: (CvmdVideoFrame) -> Unit) {
        frameListeners.addIfAbsent(listener)
        lastCsdByPeer.values.forEach { csd -> runCatching { listener(csd) } }
        lastIdrByPeer.values.forEach { idr -> runCatching { listener(idr) } }
    }

    fun removeFrameListener(listener: (CvmdVideoFrame) -> Unit) {
        frameListeners.remove(listener)
    }

    fun addAudioListener(listener: (CvmdVideoFrame) -> Unit) {
        audioListeners.addIfAbsent(listener)
    }

    fun removeAudioListener(listener: (CvmdVideoFrame) -> Unit) {
        audioListeners.remove(listener)
    }

    fun getIncomingPeerId(): String? = incomingPeerId

    fun startOutbound(context: Context, peerId: String, owner: String = OWNER_SCREEN_CAST) {
        synchronized(outboundLock) {
            outboundOwners.add(owner)
            if (senderRunning.get() && targetPeerId == peerId) {
                return
            }
            stopOutboundLocked(clearOwners = false)
            val cvdtEp = dev.coval.app.vfs.CvdtDataClientPool.getEndpoint(peerId)
            val live = dev.coval.app.network.LivePeerRegistry.snapshot().firstOrNull { it.deviceId == peerId }
            val trusted = AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == peerId }
            val host = cvdtEp?.first?.takeIf { it.isNotBlank() }
                ?: live?.hostAddress?.takeIf { it.isNotBlank() }
                ?: trusted?.lastHostAddress.orEmpty()
            val port = cvdtEp?.second?.takeIf { it > 0 }
                ?: live?.controlPort?.takeIf { it > 0 }
                ?: trusted?.controlPort?.takeIf { it > 0 }
                ?: 47820
            if (host.isBlank()) {
                outboundOwners.remove(owner)
                android.util.Log.w("CovalCvmd", "startOutbound aborted: no host for peer=$peerId")
                return
            }
            android.util.Log.i("CovalCvmd", "startOutbound connecting to $host:$port for peer=$peerId owner=$owner")
            targetPeerId = peerId
            sendQueue.clear()
            val mySession = outboundSessionSeq.incrementAndGet()
            senderRunning.set(true)
            val appCtx = context.applicationContext

            senderThread = Thread({
                var client: LanTlsClient? = null
                var dos: DataOutputStream? = null
                try {
                    val identity = AndroidIdentityStore.loadOrCreate()
                    client = LanTlsClient.connect(
                        host, port, identity.keyManagers,
                        expectedRemoteDeviceId = peerId,
                        isRevoked = { AndroidTrustStore.isRevoked(appCtx, it) },
                        timeoutMs = 5_000
                    )
                    client.setReadTimeout(0)
                    dos = DataOutputStream(client.rawOutputStream)
                    dos.write(MAGIC)
                    dos.flush()
                    android.util.Log.i("CovalCvmd", "startOutbound connected to $host:$port")

                    while (senderRunning.get() && outboundSessionSeq.get() == mySession) {
                        val frame = sendQueue.take()
                        if (!senderRunning.get() || outboundSessionSeq.get() != mySession) break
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
                } catch (t: Throwable) {
                    android.util.Log.w("CovalCvmd", "startOutbound error ($host:$port): ${t.javaClass.simpleName}: ${t.message}")
                } finally {
                    runCatching { dos?.close() }
                    runCatching { client?.close() }
                    if (outboundSessionSeq.get() == mySession) {
                        senderRunning.set(false)
                    }
                }
            }, "CovalCvmdSend").apply { isDaemon = true; start() }
        }
    }

    fun enqueueFrame(peerId: String, flags: Int, width: Int, height: Int, captureMonoUs: Long, payload: ByteArray) {
        if (!senderRunning.get() || targetPeerId != peerId) return
        val frame = CvmdVideoFrame(peerId, flags, width, height, captureMonoUs, payload)
        if (isAudioFrame(flags)) {
            if (sendQueue.remainingCapacity() > 8) {
                sendQueue.offer(frame)
            }
            return
        }
        if (isVirtualCamOrMic(flags)) {
            if ((flags and FLAG_VIRTUAL_CAM_NV12) != 0 && sendQueue.size >= 3) {
                sendQueue.removeIf { (it.flags and FLAG_VIRTUAL_CAM_NV12) != 0 }
            }
            if (sendQueue.remainingCapacity() > 2) sendQueue.offer(frame)
            return
        }
        val isCsd = (flags and MediaFragmentFlags.CODEC_CSD) != 0
        val isIdr = (flags and MediaFragmentFlags.KEYFRAME_IDR) != 0
        // Never drop a single P-frame (breaks HEVC/H.264 reference chain -> DecodingError & freeze!).
        // If queue is backed up when a fresh IDR arrives, flush stale queued frames cleanly before enqueueing the IDR.
        if (isIdr && sendQueue.size >= 12) {
            val csdKeep = ArrayList<CvmdVideoFrame>(2)
            while (true) {
                val old = sendQueue.poll() ?: break
                if ((old.flags and MediaFragmentFlags.CODEC_CSD) != 0) csdKeep.add(old)
            }
            csdKeep.forEach { sendQueue.offer(it) }
        }
        if (isCsd && sendQueue.remainingCapacity() == 0) {
            sendQueue.poll()
        }
        sendQueue.offer(frame)
    }

    fun stopOutbound(owner: String? = null) {
        synchronized(outboundLock) {
            if (owner == null || owner == OWNER_ALL) {
                stopOutboundLocked(clearOwners = true)
            } else {
                outboundOwners.remove(owner)
                if (outboundOwners.isEmpty()) {
                    stopOutboundLocked(clearOwners = false)
                }
            }
        }
    }

    private fun stopOutboundLocked(clearOwners: Boolean) {
        if (clearOwners) outboundOwners.clear()
        senderRunning.set(false)
        targetPeerId = null
        sendQueue.clear()
        senderThread?.interrupt()
        senderThread = null
    }

    fun handleIncomingStream(context: Context, peerId: String, input: InputStream) {
        incomingPeerId = peerId
        _activeIncomingPeers.value = _activeIncomingPeers.value + peerId
        val peerName = AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == peerId }?.deviceName
            ?: peerId.take(8)
        ScreenCastWindowActivity.launch(context, peerId, peerName)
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
                if (isAudioFrame(flags)) {
                    audioListeners.forEach { runCatching { it(frame) } }
                    continue
                }
                if ((flags and MediaFragmentFlags.CODEC_CSD) != 0) {
                    lastCsdByPeer[peerId] = frame
                }
                if ((flags and MediaFragmentFlags.KEYFRAME_IDR) != 0) {
                    lastIdrByPeer[peerId] = frame
                } else if ((flags and MediaFragmentFlags.CODEC_CSD) == 0) {
                    lastIdrByPeer.remove(peerId)
                }
                frameListeners.forEach { runCatching { it(frame) } }
            }
        } catch (_: Throwable) {
        } finally {
            lastCsdByPeer.remove(peerId)
            lastIdrByPeer.remove(peerId)
            _activeIncomingPeers.value = _activeIncomingPeers.value - peerId
            if (incomingPeerId == peerId) incomingPeerId = null
        }
    }
}
