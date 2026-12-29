package dev.coval.app.ui

import android.graphics.SurfaceTexture
import android.media.MediaCodec
import android.media.MediaFormat
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import dev.coval.app.media.AndroidScreenCastEngine
import dev.coval.app.media.CvmdMediaTransport
import dev.coval.app.media.CvmdVideoFrame
import dev.coval.core.media.MediaFragmentFlags

/**
 * Hardware HEVC / AV1 / H.264 MediaCodec video view backed by TextureView so Compose clipping,
 * aspect ratio, and scaling match 100% accurately with zero SurfaceView coordinate offset.
 */
@Composable
fun AndroidVideoDecoderView(
    peerId: String,
    modifier: Modifier = Modifier,
    onStreamMeta: (codecLabel: String, width: Int, height: Int) -> Unit = { _, _, _ -> }
) {
    var aspectRatio by remember { mutableFloatStateOf(9f / 20f) }
    var hasFrame by remember { mutableStateOf(false) }

    val decoderState = remember(peerId) { TextureMultiCodecDecoder() }
    val mainHandler = remember { android.os.Handler(android.os.Looper.getMainLooper()) }

    DisposableEffect(peerId) {
        var lastMetaLabel = ""
        var lastMetaW = 0
        var lastMetaH = 0
        var postedHasFrame = false
        val listener: (CvmdVideoFrame) -> Unit = { frame ->
            if (frame.peerId == peerId && frame.payload.isNotEmpty()) {
                if (frame.width > 0 && frame.height > 0) {
                    val mime = AndroidScreenCastEngine.mimeForCodecFlag(frame.flags)
                    val label = when (mime) {
                        MediaFormat.MIMETYPE_VIDEO_HEVC -> "HEVC"
                        MediaFormat.MIMETYPE_VIDEO_AV1 -> "AV1"
                        else -> "H.264"
                    }
                    if (label != lastMetaLabel || frame.width != lastMetaW || frame.height != lastMetaH || !postedHasFrame) {
                        lastMetaLabel = label
                        lastMetaW = frame.width
                        lastMetaH = frame.height
                        postedHasFrame = true
                        val nextRatio = (frame.width.toFloat() / frame.height.toFloat()).coerceIn(0.38f, 2.6f)
                        mainHandler.post {
                            if (kotlin.math.abs(nextRatio - aspectRatio) > 0.02f) aspectRatio = nextRatio
                            if (!hasFrame) hasFrame = true
                            onStreamMeta(label, frame.width, frame.height)
                        }
                    }
                } else if (!postedHasFrame) {
                    postedHasFrame = true
                    mainHandler.post { if (!hasFrame) hasFrame = true }
                }
                decoderState.submitFrame(frame)
            }
        }
        CvmdMediaTransport.addFrameListener(listener)
        onDispose {
            CvmdMediaTransport.removeFrameListener(listener)
            mainHandler.removeCallbacksAndMessages(null)
            decoderState.release()
        }
    }

    BoxWithConstraints(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.Center
    ) {
        val availW = maxWidth
        val availH = maxHeight
        val availRatio = if (availH.value > 0f) availW.value / availH.value else 1f
        val (finalW, finalH) = if (aspectRatio > availRatio) {
            availW to (availW / aspectRatio)
        } else {
            (availH * aspectRatio) to availH
        }

        Box(
            modifier = Modifier.width(finalW).height(finalH).background(Color.Black),
            contentAlignment = Alignment.Center
        ) {
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    TextureView(ctx).apply {
                        isOpaque = true
                        surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                            override fun onSurfaceTextureAvailable(st: SurfaceTexture, width: Int, height: Int) {
                                decoderState.attachSurface(Surface(st))
                            }

                            override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, width: Int, height: Int) = Unit

                            override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                                decoderState.detachSurface()
                                return true
                            }

                            override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
                        }
                    }
                }
            )
            if (!hasFrame) {
                Text(
                    text = "等待对端画面…",
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color.White.copy(alpha = 0.72f)
                )
            }
        }
    }
}

private class TextureMultiCodecDecoder {
    private val lock = Any()
    private var surface: Surface? = null
    private var codec: MediaCodec? = null
    private var configuredMime: String = ""
    private var configuredW = 0
    private var configuredH = 0
    private var lastCsd: ByteArray? = null
    private var pendingIdr: CvmdVideoFrame? = null
    private var skippedSincePendingIdr = false
    private var gotKeyframe = false

    fun attachSurface(s: Surface) = synchronized(lock) {
        surface?.release()
        surface = s
        pendingIdr?.let { idr ->
            val staleChain = skippedSincePendingIdr
            pendingIdr = null
            skippedSincePendingIdr = false
            submitFrameLocked(idr)
            // If P-frames were skipped while surface was unavailable, keep the rendered IDR on screen
            // but wait for the next live IDR before decoding P-frames so we never corrupt the reference chain.
            if (staleChain) gotKeyframe = false
        }
    }

    fun detachSurface() = synchronized(lock) {
        releaseCodecLocked()
        pendingIdr = null
        skippedSincePendingIdr = false
        gotKeyframe = false
        surface?.release()
        surface = null
    }

    fun submitFrame(frame: CvmdVideoFrame) = synchronized(lock) {
        submitFrameLocked(frame)
    }

    private fun submitFrameLocked(frame: CvmdVideoFrame) {
        val isCsd = (frame.flags and MediaFragmentFlags.CODEC_CSD) != 0
        val isKey = (frame.flags and MediaFragmentFlags.KEYFRAME_IDR) != 0
        if (isCsd) lastCsd = frame.payload
        if (isKey) {
            pendingIdr = frame
            skippedSincePendingIdr = false
        }

        val s = surface
        if (s == null) {
            if (!isCsd && !isKey && pendingIdr != null) skippedSincePendingIdr = true
            return
        }
        if (isCsd && codec == null) return

        val mime = AndroidScreenCastEngine.mimeForCodecFlag(frame.flags)
        val w = frame.width.coerceAtLeast(320)
        val h = frame.height.coerceAtLeast(320)
        if (codec == null || mime != configuredMime || w != configuredW || h != configuredH) {
            releaseCodecLocked()
            var createdDec: MediaCodec? = null
            runCatching {
                val fmt = MediaFormat.createVideoFormat(mime, w, h).apply {
                    setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, maxOf(w * h, 1024 * 1024))
                    if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
                        setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                    }
                    setInteger(MediaFormat.KEY_PRIORITY, 0)
                    setInteger(MediaFormat.KEY_OPERATING_RATE, Short.MAX_VALUE.toInt())
                }
                val dec = MediaCodec.createDecoderByType(mime)
                createdDec = dec
                dec.configure(fmt, s, null, 0)
                dec.setVideoScalingMode(MediaCodec.VIDEO_SCALING_MODE_SCALE_TO_FIT)
                dec.start()
                codec = dec
                createdDec = null
                configuredMime = mime
                configuredW = w
                configuredH = h
                gotKeyframe = false
                lastCsd?.let { csd -> feedBufferLocked(dec, csd, 0L, MediaCodec.BUFFER_FLAG_CODEC_CONFIG) }
            }.onFailure {
                runCatching { createdDec?.release() }
                releaseCodecLocked()
                return
            }
        }

        val dec = codec ?: return
        if (!isCsd && !gotKeyframe) {
            if (!isKey) return
            gotKeyframe = true
        }
        val codecFlags = if (isCsd) MediaCodec.BUFFER_FLAG_CODEC_CONFIG else 0
        val queued = feedBufferLocked(dec, frame.payload, frame.captureMonoUs, codecFlags)
        if (!queued && !isCsd) {
            // Never continue decoding P-frames after a dropped/truncated frame; wait for next clean IDR.
            gotKeyframe = false
        }
        drainOutputsLocked(dec)
    }

    private fun feedBufferLocked(dec: MediaCodec, data: ByteArray, ptsUs: Long, flags: Int): Boolean {
        var inIdx = -1
        for (attempt in 0 until 3) {
            drainOutputsLocked(dec)
            inIdx = runCatching { dec.dequeueInputBuffer(8_000L) }.getOrDefault(-1)
            if (inIdx >= 0) break
        }
        if (inIdx < 0) return false
        val buf = dec.getInputBuffer(inIdx) ?: return false
        buf.clear()
        if (data.size > buf.remaining()) {
            runCatching { dec.queueInputBuffer(inIdx, 0, 0, ptsUs, 0) }
            return false
        }
        buf.put(data, 0, data.size)
        return runCatching {
            dec.queueInputBuffer(inIdx, 0, data.size, ptsUs, flags)
            true
        }.getOrDefault(false)
    }

    private fun drainOutputsLocked(dec: MediaCodec) {
        val info = MediaCodec.BufferInfo()
        while (true) {
            val outIdx = runCatching { dec.dequeueOutputBuffer(info, 0L) }.getOrDefault(-1)
            if (outIdx >= 0) runCatching { dec.releaseOutputBuffer(outIdx, true) } else break
        }
    }

    fun release() = synchronized(lock) {
        releaseCodecLocked()
        pendingIdr = null
        skippedSincePendingIdr = false
        lastCsd = null
        gotKeyframe = false
        surface?.release()
        surface = null
    }

    private fun releaseCodecLocked() {
        runCatching { codec?.stop() }
        runCatching { codec?.release() }
        codec = null
        configuredMime = ""
        configuredW = 0
        configuredH = 0
    }
}
