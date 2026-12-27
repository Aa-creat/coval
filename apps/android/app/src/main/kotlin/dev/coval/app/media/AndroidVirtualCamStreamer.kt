package dev.coval.app.media

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.media.AudioFormat
import android.media.AudioRecord
import android.media.Image
import android.media.ImageReader
import android.media.MediaRecorder
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Streams phone Camera2 frames as tightly-packed NV12 (`FLAG_VIRTUAL_CAM_NV12`) and optional
 * 48 kHz mono PCM16 microphone audio (`FLAG_VIRTUAL_MIC_PCM`) over the existing CVMD mTLS link
 * into Windows `VirtualCamHost` + `Coval.VirtualCamSource.dll`.
 */
class AndroidVirtualCamStreamer(
    private val context: Context,
    private val peerId: String,
    private val width: Int = 640,
    private val height: Int = 480,
    private val useFrontCamera: Boolean = false,
    private val enableMic: Boolean = true,
    private val onStopped: () -> Unit = {}
) {
    private val running = AtomicBoolean(false)
    private var bgThread: HandlerThread? = null
    private var bgHandler: Handler? = null
    private var imageReader: ImageReader? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var micThread: Thread? = null
    @Volatile private var lastFrameMonoMs: Long = 0L

    @SuppressLint("MissingPermission")
    fun start(): Boolean {
        if (!running.compareAndSet(false, true)) return false
        val cm = context.getSystemService(CameraManager::class.java)
        val camId = cm?.let { pickCameraId(it, useFrontCamera) }
        if (cm == null || camId == null) {
            running.set(false)
            return false
        }

        val thread = HandlerThread("CovalVCam").apply { start() }
        bgThread = thread
        val handler = Handler(thread.looper)
        bgHandler = handler

        val reader = ImageReader.newInstance(width, height, ImageFormat.YUV_420_888, 3)
        imageReader = reader
        reader.setOnImageAvailableListener({ r ->
            val img = r.acquireLatestImage() ?: return@setOnImageAvailableListener
            try {
                if (!running.get()) return@setOnImageAvailableListener
                val nowMs = SystemClock.elapsedRealtime()
                if (nowMs - lastFrameMonoMs < 33L) return@setOnImageAvailableListener // ~30 fps cap
                lastFrameMonoMs = nowMs
                val nv12 = yuv420ToNv12(img)
                val monoUs = SystemClock.elapsedRealtimeNanos() / 1000L
                CvmdMediaTransport.enqueueFrame(
                    peerId,
                    CvmdMediaTransport.FLAG_VIRTUAL_CAM_NV12,
                    img.width,
                    img.height,
                    monoUs,
                    nv12
                )
            } finally {
                img.close()
            }
        }, handler)

        CvmdMediaTransport.startOutbound(context, peerId, CvmdMediaTransport.OWNER_VIRTUAL_CAM)
        if (enableMic) startMicLoop()
        openCameraWithRetry(cm, camId, reader, handler, attempt = 0)
        return true
    }

    @SuppressLint("MissingPermission")
    private fun openCameraWithRetry(
        cm: CameraManager,
        camId: String,
        reader: ImageReader,
        handler: Handler,
        attempt: Int
    ) {
        if (!running.get()) return
        android.util.Log.i("CovalVCam", "openCamera id=$camId front=$useFrontCamera attempt=$attempt")
        runCatching {
            cm.openCamera(camId, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    if (!running.get()) {
                        camera.close()
                        return
                    }
                    cameraDevice = camera
                    createSession(camera, reader, handler)
                }

                override fun onDisconnected(camera: CameraDevice) {
                    camera.close()
                    stop()
                }

                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    android.util.Log.w("CovalVCam", "openCamera onError=$error attempt=$attempt")
                    if (running.get() && attempt < 3 &&
                        (error == ERROR_CAMERA_IN_USE || error == ERROR_MAX_CAMERAS_IN_USE)
                    ) {
                        handler.postDelayed({ openCameraWithRetry(cm, camId, reader, handler, attempt + 1) }, 250L)
                    } else {
                        stop()
                    }
                }
            }, handler)
        }.onFailure { err ->
            android.util.Log.w("CovalVCam", "openCamera throw ${err.javaClass.simpleName} attempt=$attempt")
            val transient = err is CameraAccessException && (
                err.reason == CameraAccessException.CAMERA_IN_USE ||
                    err.reason == CameraAccessException.MAX_CAMERAS_IN_USE ||
                    err.reason == CameraAccessException.CAMERA_DISCONNECTED
                )
            if (transient && running.get() && attempt < 3) {
                handler.postDelayed({ openCameraWithRetry(cm, camId, reader, handler, attempt + 1) }, 250L)
            } else {
                stop()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun createSession(camera: CameraDevice, reader: ImageReader, handler: Handler) {
        val surface = reader.surface
        runCatching {
            camera.createCaptureSession(listOf(surface), object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    if (!running.get()) {
                        session.close()
                        return
                    }
                    captureSession = session
                    runCatching {
                        val req = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                            addTarget(surface)
                            set(android.hardware.camera2.CaptureRequest.CONTROL_MODE, android.hardware.camera2.CaptureRequest.CONTROL_MODE_AUTO)
                            set(android.hardware.camera2.CaptureRequest.CONTROL_AE_MODE, android.hardware.camera2.CaptureRequest.CONTROL_AE_MODE_ON)
                            set(android.hardware.camera2.CaptureRequest.CONTROL_AWB_MODE, android.hardware.camera2.CaptureRequest.CONTROL_AWB_MODE_AUTO)
                            set(android.hardware.camera2.CaptureRequest.CONTROL_AF_MODE, android.hardware.camera2.CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO)
                        }.build()
                        session.setRepeatingRequest(req, null, handler)
                    }
                }

                override fun onConfigureFailed(session: CameraCaptureSession) {
                    stop()
                }
            }, handler)
        }.onFailure { stop() }
    }

    @SuppressLint("MissingPermission")
    private fun startMicLoop() {
        val sr = 48_000
        val frameSamples = sr / 50 // 20ms mono = 960 samples
        val minBuf = AudioRecord.getMinBufferSize(sr, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT)
        if (minBuf <= 0) return
        val rec = runCatching {
            AudioRecord(
                MediaRecorder.AudioSource.VOICE_COMMUNICATION,
                sr,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
                maxOf(minBuf, frameSamples * 8)
            )
        }.getOrNull() ?: return
        if (rec.state != AudioRecord.STATE_INITIALIZED) {
            rec.release()
            return
        }
        micThread = Thread({
            val pcm = ShortArray(frameSamples)
            try {
                rec.startRecording()
                while (running.get()) {
                    var filled = 0
                    while (filled < pcm.size && running.get()) {
                        val n = rec.read(pcm, filled, pcm.size - filled)
                        if (n <= 0) break
                        filled += n
                    }
                    if (filled < pcm.size || !running.get()) continue
                    val raw = ByteArray(pcm.size * 2)
                    ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN).asShortBuffer().put(pcm)
                    val monoUs = SystemClock.elapsedRealtimeNanos() / 1000L
                    CvmdMediaTransport.enqueueFrame(peerId, CvmdMediaTransport.FLAG_VIRTUAL_MIC_PCM, sr, 1, monoUs, raw)
                }
            } finally {
                runCatching { rec.stop() }
                runCatching { rec.release() }
            }
        }, "CovalVMic").apply { isDaemon = true; start() }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        micThread?.interrupt()
        micThread = null
        runCatching { captureSession?.close() }
        captureSession = null
        runCatching { cameraDevice?.close() }
        cameraDevice = null
        runCatching { imageReader?.close() }
        imageReader = null
        runCatching { bgThread?.quitSafely() }
        bgThread = null
        bgHandler = null
        CvmdMediaTransport.stopOutbound(CvmdMediaTransport.OWNER_VIRTUAL_CAM)
        onStopped()
    }

    companion object {
        private fun pickCameraId(cm: CameraManager, front: Boolean): String? {
            val wanted = if (front) CameraCharacteristics.LENS_FACING_FRONT else CameraCharacteristics.LENS_FACING_BACK
            val ids = runCatching { cm.cameraIdList }.getOrDefault(emptyArray())
            return ids.firstOrNull { id ->
                runCatching { cm.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == wanted }.getOrDefault(false)
            } ?: ids.firstOrNull()
        }

        private fun yuv420ToNv12(image: Image): ByteArray {
            val w = image.width
            val h = image.height
            val out = ByteArray(w * h * 3 / 2)
            val yPlane = image.planes[0]
            val uPlane = image.planes[1]
            val vPlane = image.planes[2]

            val yBuf = yPlane.buffer
            val yRowStride = yPlane.rowStride
            val yPixStride = yPlane.pixelStride
            var dst = 0
            for (row in 0 until h) {
                val rowOff = row * yRowStride
                if (yPixStride == 1) {
                    yBuf.position(rowOff)
                    yBuf.get(out, dst, w)
                    dst += w
                } else {
                    for (col in 0 until w) {
                        out[dst++] = yBuf.get(rowOff + col * yPixStride)
                    }
                }
            }

            val uBuf = uPlane.buffer
            val vBuf = vPlane.buffer
            val uvRowStride = uPlane.rowStride
            val uvPixStride = uPlane.pixelStride
            val vRowStride = vPlane.rowStride
            val vPixStride = vPlane.pixelStride
            val halfH = h / 2
            val halfW = w / 2
            for (row in 0 until halfH) {
                val uRow = row * uvRowStride
                val vRow = row * vRowStride
                for (col in 0 until halfW) {
                    out[dst++] = uBuf.get(uRow + col * uvPixStride)
                    out[dst++] = vBuf.get(vRow + col * vPixStride)
                }
            }
            return out
        }
    }
}
