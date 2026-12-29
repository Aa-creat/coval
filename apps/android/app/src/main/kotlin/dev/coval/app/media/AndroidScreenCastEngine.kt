package dev.coval.app.media

import android.content.Context
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.media.projection.MediaProjection
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.view.Surface
import android.view.WindowManager
import dev.coval.core.media.MediaAbrController
import dev.coval.core.media.MediaFragmentFlags
import dev.coval.core.media.MediaFragmenter
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import kotlin.math.roundToInt

class AndroidScreenCastEngine(
    private val projection: MediaProjection,
    initialWidth: Int,
    initialHeight: Int,
    private val densityDpi: Int,
    private val mimeType: String = pickDefaultHardwareMime(),
    private val abr: MediaAbrController = MediaAbrController(),
    private val getBufferedBytes: () -> Long = { 0L },
    private val onFragmentReady: (ByteArray) -> Unit,
    private val onEncodedAccessUnit: ((flags: Int, width: Int, height: Int, captureMonoUs: Long, bytes: ByteArray) -> Unit)? = null,
    private val onStopped: () -> Unit = {}
) {
    private val running = AtomicBoolean(false)
    private val streamEpoch = AtomicInteger(1)
    private val frameSeq = AtomicLong(1)
    private val codecRwLock = ReentrantReadWriteLock()

    @Volatile private var rawWidth: Int = alignEven(initialWidth)
    @Volatile private var rawHeight: Int = alignEven(initialHeight)
    @Volatile private var maxLongEdge: Int = 0
    @Volatile private var width: Int = alignEven(initialWidth)
    @Volatile private var height: Int = alignEven(initialHeight)
    @Volatile private var currentBitrateBps: Int = abr.currentBitrateBps
    private var codec: MediaCodec? = null
    private var inputSurface: Surface? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var drainThread: Thread? = null
    private var callbackThread: HandlerThread? = null

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onCapturedContentResize(width: Int, height: Int) {
            if (width > 0 && height > 0) resize(width, height)
        }

        override fun onStop() {
            stop()
        }
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val cbThread = HandlerThread("CovalProjCb").apply { start() }
        callbackThread = cbThread
        projection.registerCallback(projectionCallback, Handler(cbThread.looper))

        codecRwLock.write {
            val (enc, surf) = createAndStartEncoder(width, height, abr.currentBitrateBps)
            codec = enc
            inputSurface = surf
            virtualDisplay = projection.createVirtualDisplay(
                "CovalScreenCast",
                width,
                height,
                densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                surf,
                null,
                Handler(cbThread.looper)
            )
        }
        startDrainLoop()
    }

    /**
     * Rotation-safe resize: keeps the existing MediaProjection token alive without re-prompting the user.
     */
    fun resize(newWidth: Int, newHeight: Int): Boolean {
        rawWidth = alignEven(newWidth)
        rawHeight = alignEven(newHeight)
        val (w, h) = computeScaledSize(rawWidth, rawHeight, maxLongEdge)
        if (!running.get() || (w == width && h == height)) return false
        codecRwLock.write {
            val (newCodec, newSurf) = createAndStartEncoder(w, h, currentBitrateBps)
            val oldCodec = codec
            val oldSurf = inputSurface
            width = w
            height = h
            streamEpoch.incrementAndGet()
            // On Android 14/15/16, releasing & calling projection.createVirtualDisplay() again revokes the token.
            // Detach surface first -> resize VirtualDisplay -> attach new Surface so SurfaceFlinger resets viewport cleanly.
            virtualDisplay?.surface = null
            virtualDisplay?.resize(w, h, densityDpi)
            virtualDisplay?.surface = newSurf
            codec = newCodec
            inputSurface = newSurf
            runCatching { oldCodec?.stop() }
            runCatching { oldCodec?.release() }
            runCatching { oldSurf?.release() }
        }
        return true
    }

    fun setMaxLongEdge(edge: Int) {
        maxLongEdge = edge.coerceAtLeast(0)
        val recBps = (recommendedBitrateMbps(rawWidth, rawHeight, maxLongEdge, mimeType) * 1_000_000f).toInt()
        currentBitrateBps = recBps.coerceIn(MediaAbrController.MIN_BITRATE_BPS, 50_000_000)
        if (!resize(rawWidth, rawHeight)) {
            applyBitrate(currentBitrateBps)
        }
    }

    fun applyBitrate(bitrateBps: Int) {
        val clamped = bitrateBps.coerceIn(MediaAbrController.MIN_BITRATE_BPS, 50_000_000)
        currentBitrateBps = clamped
        codecRwLock.read {
            val enc = codec ?: return
            val params = Bundle().apply {
                putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, clamped)
                putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
            }
            runCatching { enc.setParameters(params) }
        }
    }

    fun requestSyncFrame() {
        streamEpoch.incrementAndGet()
        codecRwLock.read {
            val enc = codec ?: return
            val params = Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0) }
            runCatching { enc.setParameters(params) }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        codecRwLock.write {
            runCatching { virtualDisplay?.release() }
            virtualDisplay = null
            runCatching { codec?.stop() }
            runCatching { codec?.release() }
            codec = null
            runCatching { inputSurface?.release() }
            inputSurface = null
        }
        runCatching { projection.unregisterCallback(projectionCallback) }
        runCatching { projection.stop() }
        runCatching { callbackThread?.quitSafely() }
        callbackThread = null
        drainThread?.interrupt()
        drainThread = null
        onStopped()
    }

    private fun createAndStartEncoder(w: Int, h: Int, bitrateBps: Int): Pair<MediaCodec, Surface> {
        val format = MediaFormat.createVideoFormat(mimeType, w, h).apply {
            setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
            setInteger(MediaFormat.KEY_BIT_RATE, bitrateBps)
            setInteger(MediaFormat.KEY_FRAME_RATE, 60)
            setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 4)
            setInteger(MediaFormat.KEY_PRIORITY, 0)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
        }
        var enc: MediaCodec? = null
        var surf: Surface? = null
        try {
            enc = MediaCodec.createEncoderByType(mimeType)
            enc.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            surf = enc.createInputSurface()
            enc.start()
            return enc to surf
        } catch (t: Throwable) {
            runCatching { surf?.release() }
            runCatching { enc?.release() }
            throw t
        }
    }

    private fun startDrainLoop() {
        drainThread = Thread({
            val info = MediaCodec.BufferInfo()
            while (running.get()) {
                var emitAu: Triple<Int, ByteArray, Long>? = null
                var emitW = 0
                var emitH = 0
                var emitEpoch = 0
                val keepGoing = codecRwLock.read {
                    val enc = codec ?: return@read false
                    val idx = runCatching { enc.dequeueOutputBuffer(info, 50_000L) }.getOrDefault(-1)
                    if (idx < 0) return@read true
                    try {
                        if (info.size > 0) {
                            val isCsd = (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0
                            val isKey = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                            val dropP = !isCsd && !isKey && abr.shouldDropPFrame(getBufferedBytes())
                            if (!dropP) {
                                val buf = enc.getOutputBuffer(idx)
                                if (buf != null) {
                                    buf.position(info.offset)
                                    buf.limit(info.offset + info.size)
                                    val bytes = ByteArray(info.size)
                                    buf.get(bytes)
                                    val codecFlag = codecFlagForMime(mimeType)
                                    val flags = (if (isKey) MediaFragmentFlags.KEYFRAME_IDR else 0) or
                                        (if (isCsd) MediaFragmentFlags.CODEC_CSD else 0) or
                                        codecFlag
                                    emitAu = Triple(flags, bytes, SystemClock.elapsedRealtimeNanos() / 1000L)
                                    emitW = width
                                    emitH = height
                                    emitEpoch = streamEpoch.get() and 0xFF
                                }
                            }
                        }
                    } finally {
                        runCatching { enc.releaseOutputBuffer(idx, false) }
                    }
                    true
                }
                if (!keepGoing) break
                emitAu?.let { (flags, bytes, captureUs) ->
                    onEncodedAccessUnit?.invoke(flags, emitW, emitH, captureUs, bytes)
                    val fid = frameSeq.getAndIncrement()
                    val frags = MediaFragmenter.fragment(emitEpoch, fid, flags, captureUs, bytes)
                    frags.forEach(onFragmentReady)
                }
            }
        }, "CovalEncDrain").apply { isDaemon = true; start() }
    }

    companion object {
        const val CODEC_MASK = 0x30
        const val CODEC_H264 = 0x00
        const val CODEC_HEVC = 0x10
        const val CODEC_AV1 = 0x20

        fun codecFlagForMime(mime: String): Int = when (mime) {
            MediaFormat.MIMETYPE_VIDEO_HEVC -> CODEC_HEVC
            MediaFormat.MIMETYPE_VIDEO_AV1 -> CODEC_AV1
            else -> CODEC_H264
        }

        fun mimeForCodecFlag(flags: Int): String = when (flags and CODEC_MASK) {
            CODEC_HEVC -> MediaFormat.MIMETYPE_VIDEO_HEVC
            CODEC_AV1 -> MediaFormat.MIMETYPE_VIDEO_AV1
            else -> MediaFormat.MIMETYPE_VIDEO_AVC
        }

        fun hasHardwareEncoder(mime: String): Boolean {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return mime == MediaFormat.MIMETYPE_VIDEO_AVC
            val list = MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos
            return list.any { info ->
                info.isEncoder && info.isHardwareAccelerated && !info.isSoftwareOnly &&
                    info.supportedTypes.any { it.equals(mime, ignoreCase = true) }
            }
        }

        fun pickDefaultHardwareMime(): String = when {
            hasHardwareEncoder(MediaFormat.MIMETYPE_VIDEO_AV1) -> MediaFormat.MIMETYPE_VIDEO_AV1
            hasHardwareEncoder(MediaFormat.MIMETYPE_VIDEO_HEVC) -> MediaFormat.MIMETYPE_VIDEO_HEVC
            else -> MediaFormat.MIMETYPE_VIDEO_AVC
        }

        fun getRealDisplaySize(context: Context): Pair<Int, Int> {
            val wm = context.getSystemService(WindowManager::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && wm != null) {
                val bounds = wm.currentWindowMetrics.bounds
                if (bounds.width() > 0 && bounds.height() > 0) {
                    return alignEven(bounds.width()) to alignEven(bounds.height())
                }
            }
            val dm = context.resources.displayMetrics
            return alignEven(dm.widthPixels) to alignEven(dm.heightPixels)
        }

        fun recommendedBitrateMbps(rawW: Int, rawH: Int, maxEdge: Int, mime: String): Float {
            val (outW, outH) = computeScaledSize(rawW, rawH, maxEdge)
            return recommendedBitrateForOutput(outW, outH, mime)
        }

        fun recommendedBitrateForOutput(outW: Int, outH: Int, mime: String): Float {
            val mp = (outW.coerceAtLeast(320).toDouble() * outH.coerceAtLeast(320).toDouble()) / 1_000_000.0
            val mbpsPerMp = when (mime) {
                MediaFormat.MIMETYPE_VIDEO_AV1 -> 2.3
                MediaFormat.MIMETYPE_VIDEO_HEVC -> 2.9
                else -> 3.8
            }
            val raw = (mp * mbpsPerMp).coerceIn(1.5, 50.0)
            return ((raw * 2.0).roundToInt() / 2.0f).coerceIn(1.5f, 50.0f)
        }

        fun computeScaledSize(w: Int, h: Int, maxEdge: Int): Pair<Int, Int> {
            if (maxEdge <= 0) return alignEven(w) to alignEven(h)
            val longSide = maxOf(w, h)
            if (longSide <= maxEdge) return alignEven(w) to alignEven(h)
            val scale = maxEdge.toDouble() / longSide.toDouble()
            return alignEven((w * scale).toInt()) to alignEven((h * scale).toInt())
        }

        private fun alignEven(v: Int): Int = (v.coerceAtLeast(320) and 1.inv())
    }
}
