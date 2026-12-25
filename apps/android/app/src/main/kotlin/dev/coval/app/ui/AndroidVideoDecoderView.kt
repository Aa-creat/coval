package dev.coval.app.ui

import android.media.MediaCodec
import android.media.MediaFormat
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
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
import dev.coval.app.media.CvmdMediaTransport
import dev.coval.app.media.CvmdVideoFrame
import dev.coval.core.media.MediaFragmentFlags

/**
 * Hardware H.264 MediaCodec video surface that decodes incoming CVMD frames directly to GPU.
 */
@Composable
fun AndroidVideoDecoderView(
    peerId: String,
    modifier: Modifier = Modifier
) {
    var aspectRatio by remember { mutableFloatStateOf(16f / 9f) }
    var hasFrame by remember { mutableStateOf(false) }

    val decoderState = remember(peerId) { SurfaceH264Decoder() }

    DisposableEffect(peerId) {
        val listener: (CvmdVideoFrame) -> Unit = { frame ->
            if (frame.peerId == peerId && frame.payload.isNotEmpty()) {
                if (frame.width > 0 && frame.height > 0) {
                    val nextRatio = frame.width.toFloat() / frame.height.toFloat()
                    if (kotlin.math.abs(nextRatio - aspectRatio) > 0.02f) {
                        aspectRatio = nextRatio.coerceIn(0.35f, 3.0f)
                    }
                }
                if (!hasFrame) hasFrame = true
                decoderState.submitFrame(frame)
            }
        }
        CvmdMediaTransport.addFrameListener(listener)
        onDispose {
            CvmdMediaTransport.removeFrameListener(listener)
            decoderState.release()
        }
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .aspectRatio(aspectRatio)
            .clip(RoundedCornerShape(18.dp))
            .background(Color.Black),
        contentAlignment = Alignment.Center
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                SurfaceView(ctx).apply {
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(holder: SurfaceHolder) {
                            decoderState.attachSurface(holder.surface)
                        }

                        override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
                            decoderState.attachSurface(holder.surface)
                        }

                        override fun surfaceDestroyed(holder: SurfaceHolder) {
                            decoderState.detachSurface()
                        }
                    })
                }
            }
        )
        if (!hasFrame) {
            Text(
                text = "等待对端发送屏幕画面…",
                style = MaterialTheme.typography.bodyMedium,
                color = Color.White.copy(alpha = 0.78f)
            )
        }
    }
}

private class SurfaceH264Decoder {
    private val lock = Any()
    private var surface: Surface? = null
    private var codec: MediaCodec? = null
    private var configuredW = 0
    private var configuredH = 0
    private var lastCsd: ByteArray? = null

    fun attachSurface(s: Surface) {
        synchronized(lock) {
            surface = s
        }
    }

    fun detachSurface() {
        synchronized(lock) {
            surface = null
            releaseCodecLocked()
        }
    }

    fun submitFrame(frame: CvmdVideoFrame) {
        synchronized(lock) {
            val s = surface ?: return
            val isCsd = (frame.flags and MediaFragmentFlags.CODEC_CSD) != 0
            if (isCsd) lastCsd = frame.payload

            val w = frame.width.coerceAtLeast(320)
            val h = frame.height.coerceAtLeast(320)
            if (codec == null || w != configuredW || h != configuredH) {
                releaseCodecLocked()
                runCatching {
                    val fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, w, h)
                    val dec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                    dec.configure(fmt, s, null, 0)
                    dec.start()
                    codec = dec
                    configuredW = w
                    configuredH = h
                    lastCsd?.let { csd -> feedBufferLocked(dec, csd, 0L, MediaCodec.BUFFER_FLAG_CODEC_CONFIG) }
                }.onFailure {
                    releaseCodecLocked()
                    return
                }
            }

            val dec = codec ?: return
            val codecFlags = if (isCsd) MediaCodec.BUFFER_FLAG_CODEC_CONFIG else 0
            feedBufferLocked(dec, frame.payload, frame.captureMonoUs, codecFlags)
            drainOutputsLocked(dec)
        }
    }

    private fun feedBufferLocked(dec: MediaCodec, data: ByteArray, ptsUs: Long, flags: Int) {
        val inIdx = runCatching { dec.dequeueInputBuffer(5_000L) }.getOrDefault(-1)
        if (inIdx < 0) return
        val buf = dec.getInputBuffer(inIdx) ?: return
        buf.clear()
        val copyLen = minOf(data.size, buf.remaining())
        buf.put(data, 0, copyLen)
        runCatching { dec.queueInputBuffer(inIdx, 0, copyLen, ptsUs, flags) }
    }

    private fun drainOutputsLocked(dec: MediaCodec) {
        val info = MediaCodec.BufferInfo()
        while (true) {
            val outIdx = runCatching { dec.dequeueOutputBuffer(info, 0L) }.getOrDefault(-1)
            if (outIdx >= 0) {
                runCatching { dec.releaseOutputBuffer(outIdx, true) }
            } else {
                break
            }
        }
    }

    fun release() {
        synchronized(lock) {
            releaseCodecLocked()
            surface = null
        }
    }

    private fun releaseCodecLocked() {
        runCatching { codec?.stop() }
        runCatching { codec?.release() }
        codec = null
        configuredW = 0
        configuredH = 0
    }
}
