package dev.coval.app.media

import android.content.Context
import dev.coval.app.ScreenCastWindowActivity
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.core.media.MediaFragmentFlags
import dev.coval.core.transport.CvmdWireCodec
import dev.coval.core.transport.LanTlsClient
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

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
 * Supports concurrent multi-peer outbound and incoming streams (e.g. virtual camera to PC
 * while screen casting to a tablet) without global session preemption.
 */
object CvmdMediaTransport {
    private val MAGIC = CvmdWireCodec.MAGIC_BYTES
    const val FLAG_AUDIO_PCM = 0x80
    const val FLAG_VIRTUAL_CAM_NV12 = 0x40
    const val FLAG_VIRTUAL_MIC_PCM = 0x04
    const val OWNER_SCREEN_CAST = "screen_cast"
    const val OWNER_VIRTUAL_CAM = "virtual_cam"
    const val OWNER_ALL = "all"

    private class OutboundPeerSession(
        val peerId: String,
        val sessionSeq: Long
    ) {
        val owners: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val sendQueue = LinkedBlockingQueue<CvmdVideoFrame>(64)
        val running = AtomicBoolean(false)
        @Volatile var senderThread: Thread? = null
    }

    fun isAudioFrame(flags: Int): Boolean = (flags and FLAG_AUDIO_PCM) != 0

    fun isVirtualCamOrMic(flags: Int): Boolean =
        (flags and (FLAG_VIRTUAL_CAM_NV12 or FLAG_VIRTUAL_MIC_PCM)) != 0

    private val frameListeners = CopyOnWriteArrayList<(CvmdVideoFrame) -> Unit>()
    private val audioListeners = CopyOnWriteArrayList<(CvmdVideoFrame) -> Unit>()
    private val lastCsdByPeer = ConcurrentHashMap<String, CvmdVideoFrame>()
    private val lastIdrByPeer = ConcurrentHashMap<String, CvmdVideoFrame>()
    private val _activeIncomingPeers = MutableStateFlow<Set<String>>(emptySet())
    val activeIncomingPeers: StateFlow<Set<String>> = _activeIncomingPeers.asStateFlow()
    private val outboundLock = Any()
    private val outboundSessions = ConcurrentHashMap<String, OutboundPeerSession>()
    private val outboundSessionSeq = AtomicLong(0L)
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

    fun getIncomingPeerId(): String? = incomingPeerId ?: _activeIncomingPeers.value.firstOrNull()

    fun startOutbound(context: Context, peerId: String, owner: String = OWNER_SCREEN_CAST) {
        synchronized(outboundLock) {
            val existing = outboundSessions[peerId]
            if (existing != null && existing.running.get()) {
                existing.owners.add(owner)
                return
            }
            if (existing != null) {
                stopOutboundSessionLocked(existing)
            }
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
                android.util.Log.w("CovalCvmd", "startOutbound aborted: no host for peer=$peerId")
                return
            }
            android.util.Log.i("CovalCvmd", "startOutbound connecting to $host:$port for peer=$peerId owner=$owner")
            val session = OutboundPeerSession(peerId, outboundSessionSeq.incrementAndGet())
            session.owners.add(owner)
            session.running.set(true)
            outboundSessions[peerId] = session
            val appCtx = context.applicationContext

            session.senderThread = Thread({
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
                    android.util.Log.i("CovalCvmd", "startOutbound connected to $host:$port peer=$peerId")

                    while (session.running.get() && outboundSessions[peerId] === session) {
                        val frame = session.sendQueue.take()
                        if (!session.running.get() || outboundSessions[peerId] !== session) break
                        CvmdWireCodec.writeFrame(dos, frame.flags, frame.width, frame.height, frame.captureMonoUs, frame.payload)
                        dos.flush()
                    }
                } catch (t: Throwable) {
                    android.util.Log.w("CovalCvmd", "startOutbound error ($host:$port peer=$peerId): ${t.javaClass.simpleName}: ${t.message}")
                } finally {
                    runCatching { dos?.close() }
                    runCatching { client?.close() }
                    session.running.set(false)
                    outboundSessions.remove(peerId, session)
                }
            }, "CovalCvmdSend-${peerId.take(8)}").apply { isDaemon = true; start() }
        }
    }

    fun enqueueFrame(peerId: String, flags: Int, width: Int, height: Int, captureMonoUs: Long, payload: ByteArray) {
        val session = outboundSessions[peerId] ?: return
        if (!session.running.get()) return
        enqueueIntoQueue(session.sendQueue, CvmdVideoFrame(peerId, flags, width, height, captureMonoUs, payload))
    }

    private fun enqueueIntoQueue(queue: LinkedBlockingQueue<CvmdVideoFrame>, frame: CvmdVideoFrame) {
        val flags = frame.flags
        if (isAudioFrame(flags)) {
            if (queue.remainingCapacity() > 8) {
                queue.offer(frame)
            }
            return
        }
        if (isVirtualCamOrMic(flags)) {
            if ((flags and FLAG_VIRTUAL_CAM_NV12) != 0 && queue.size >= 3) {
                queue.removeIf { (it.flags and FLAG_VIRTUAL_CAM_NV12) != 0 }
            }
            if (queue.remainingCapacity() > 2) queue.offer(frame)
            return
        }
        val isCsd = (flags and MediaFragmentFlags.CODEC_CSD) != 0
        val isIdr = (flags and MediaFragmentFlags.KEYFRAME_IDR) != 0
        // Never drop a single P-frame (breaks HEVC/H.264 reference chain -> DecodingError & freeze!).
        // If queue is backed up when a fresh IDR arrives, flush stale queued frames cleanly before enqueueing the IDR.
        if (isIdr && queue.size >= 12) {
            val csdKeep = ArrayList<CvmdVideoFrame>(2)
            while (true) {
                val old = queue.poll() ?: break
                if ((old.flags and MediaFragmentFlags.CODEC_CSD) != 0) csdKeep.add(old)
            }
            csdKeep.forEach { queue.offer(it) }
        }
        if (isCsd && queue.remainingCapacity() == 0) {
            queue.poll()
        }
        queue.offer(frame)
    }

    @JvmOverloads
    fun stopOutbound(owner: String? = null, peerId: String? = null) {
        synchronized(outboundLock) {
            val targets = if (peerId != null) {
                listOfNotNull(outboundSessions[peerId])
            } else {
                outboundSessions.values.toList()
            }
            for (session in targets) {
                if (owner == null || owner == OWNER_ALL) {
                    stopOutboundSessionLocked(session)
                } else {
                    session.owners.remove(owner)
                    if (session.owners.isEmpty()) {
                        stopOutboundSessionLocked(session)
                    }
                }
            }
        }
    }

    private fun stopOutboundSessionLocked(session: OutboundPeerSession) {
        session.owners.clear()
        session.running.set(false)
        session.sendQueue.clear()
        session.senderThread?.interrupt()
        session.senderThread = null
        outboundSessions.remove(session.peerId, session)
    }

    internal fun activeOutboundPeerIds(): Set<String> =
        outboundSessions.entries.filter { it.value.running.get() }.map { it.key }.toSet()

    internal fun registerOutboundSessionForTest(peerId: String, owner: String): LinkedBlockingQueue<CvmdVideoFrame> {
        synchronized(outboundLock) {
            val existing = outboundSessions[peerId]
            if (existing != null && existing.running.get()) {
                existing.owners.add(owner)
                return existing.sendQueue
            }
            val session = OutboundPeerSession(peerId, outboundSessionSeq.incrementAndGet())
            session.owners.add(owner)
            session.running.set(true)
            outboundSessions[peerId] = session
            return session.sendQueue
        }
    }

    internal fun resetOutboundForTest() {
        stopOutbound(OWNER_ALL)
    }

    fun handleIncomingStream(context: Context, peerId: String, input: InputStream) {
        incomingPeerId = peerId
        _activeIncomingPeers.update { it + peerId }
        val peerName = AndroidTrustStore.loadAll(context).firstOrNull { it.deviceId == peerId }?.deviceName
            ?: peerId.take(8)
        ScreenCastWindowActivity.launch(context, peerId, peerName)
        val dis = DataInputStream(input)
        try {
            while (true) {
                val wire = CvmdWireCodec.readFrame(dis) ?: break
                val flags = wire.flags
                val frame = CvmdVideoFrame(peerId, wire.flags, wire.width, wire.height, wire.captureMonoUs, wire.payload)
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
            _activeIncomingPeers.update { it - peerId }
            if (incomingPeerId == peerId) {
                incomingPeerId = _activeIncomingPeers.value.firstOrNull()
            }
        }
    }
}
