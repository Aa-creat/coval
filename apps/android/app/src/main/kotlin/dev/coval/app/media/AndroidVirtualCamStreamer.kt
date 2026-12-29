package dev.coval.app.media

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraAccessException
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.StreamConfigurationMap
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Log
import android.util.Size
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs

/**
 * Streams phone Camera2 frames as tightly-packed NV12 (`FLAG_VIRTUAL_CAM_NV12`)
 * over the existing CVMD mTLS link into Windows `VirtualCamHost` + `Coval.VirtualCamSource.dll`.
 * Video-only: virtual microphone capture has been removed (screen-cast audio is unaffected).
 */
class AndroidVirtualCamStreamer(
    private val context: Context,
    private val peerId: String,
    private val targetWidth: Int = 1280,
    private val targetHeight: Int = 720,
    private val useFrontCamera: Boolean = false,
    private val onError: (String) -> Unit = {},
    private val onStopped: () -> Unit = {}
) {
    private val running = AtomicBoolean(false)
    @Volatile private var bgThread: HandlerThread? = null
    @Volatile private var bgHandler: Handler? = null
    @Volatile private var imageReader: ImageReader? = null
    @Volatile private var cameraDevice: CameraDevice? = null
    @Volatile private var captureSession: CameraCaptureSession? = null
    @Volatile private var lastFrameMonoMs: Long = 0L

    @SuppressLint("MissingPermission")
    fun start(): Boolean {
        if (!running.compareAndSet(false, true)) return false
        val cm = context.getSystemService(CameraManager::class.java)
        val camId = cm?.let { pickCameraId(it, useFrontCamera) }
        if (cm == null || camId == null) {
            Log.e(TAG, "No compatible camera found for front=$useFrontCamera")
            onError("camera_unavailable")
            running.set(false)
            return false
        }

        val chosenSize = pickOutputSize(cm, camId, targetWidth, targetHeight)
        Log.i(TAG, "Starting virtual cam id=$camId front=$useFrontCamera size=${chosenSize.width}x${chosenSize.height}")

        val thread = HandlerThread("CovalVCam").apply { start() }
        bgThread = thread
        val handler = Handler(thread.looper)
        bgHandler = handler

        val reader = ImageReader.newInstance(chosenSize.width, chosenSize.height, ImageFormat.YUV_420_888, 3)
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
        Log.i(TAG, "openCamera id=$camId front=$useFrontCamera attempt=$attempt")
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
                    Log.w(TAG, "Camera disconnected id=$camId")
                    camera.close()
                    onError("camera_disconnected")
                    stop()
                }

                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close()
                    Log.e(TAG, "openCamera onError=$error id=$camId attempt=$attempt")
                    if (running.get() && attempt < 3 &&
                        (error == ERROR_CAMERA_IN_USE || error == ERROR_MAX_CAMERAS_IN_USE)
                    ) {
                        handler.postDelayed({ openCameraWithRetry(cm, camId, reader, handler, attempt + 1) }, 250L)
                    } else {
                        onError("camera_open_error_$error")
                        stop()
                    }
                }
            }, handler)
        }.onFailure { err ->
            Log.e(TAG, "openCamera threw ${err.javaClass.simpleName}: ${err.message} (attempt=$attempt)")
            val transient = err is CameraAccessException && (
                err.reason == CameraAccessException.CAMERA_IN_USE ||
                    err.reason == CameraAccessException.MAX_CAMERAS_IN_USE ||
                    err.reason == CameraAccessException.CAMERA_DISCONNECTED
                )
            if (transient && running.get() && attempt < 3) {
                handler.postDelayed({ openCameraWithRetry(cm, camId, reader, handler, attempt + 1) }, 250L)
            } else {
                onError("camera_access_failed")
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
                            set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO)
                            set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                            set(CaptureRequest.CONTROL_AWB_MODE, CaptureRequest.CONTROL_AWB_MODE_AUTO)
                            set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO)
                        }.build()
                        session.setRepeatingRequest(req, null, handler)
                        Log.i(TAG, "Capture session active id=${camera.id} front=$useFrontCamera ${reader.width}x${reader.height}")
                    }.onFailure { ex ->
                        Log.e(TAG, "setRepeatingRequest failed: ${ex.javaClass.simpleName}: ${ex.message}")
                        onError("camera_repeating_request_failed")
                        stop()
                    }
                }

                override fun onConfigureFailed(session: CameraCaptureSession) {
                    Log.e(TAG, "Camera capture session onConfigureFailed id=${camera.id} size=${reader.width}x${reader.height}")
                    onError("camera_configure_failed")
                    stop()
                }
            }, handler)
        }.onFailure { ex ->
            Log.e(TAG, "createCaptureSession failed: ${ex.javaClass.simpleName}: ${ex.message}")
            onError("camera_session_failed")
            stop()
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        val handler = bgHandler
        val thread = bgThread
        bgHandler = null
        bgThread = null
        val releaseAction = Runnable {
            runCatching { captureSession?.close() }
            captureSession = null
            runCatching { cameraDevice?.close() }
            cameraDevice = null
            runCatching { imageReader?.close() }
            imageReader = null
            runCatching { thread?.quitSafely() }
        }
        if (handler != null) {
            handler.removeCallbacksAndMessages(null)
            if (!handler.post(releaseAction)) releaseAction.run()
        } else {
            releaseAction.run()
        }
        CvmdMediaTransport.stopOutbound(CvmdMediaTransport.OWNER_VIRTUAL_CAM)
        onStopped()
    }

    companion object {
        private const val TAG = "CovalVCam"

        private fun isBackwardCompatible(chars: CameraCharacteristics): Boolean {
            val caps = chars.get(CameraCharacteristics.REQUEST_AVAILABLE_CAPABILITIES) ?: return false
            return caps.contains(CameraCharacteristics.REQUEST_AVAILABLE_CAPABILITIES_BACKWARD_COMPATIBLE)
        }

        private fun pickCameraId(cm: CameraManager, front: Boolean): String? {
            val wanted = if (front) CameraCharacteristics.LENS_FACING_FRONT else CameraCharacteristics.LENS_FACING_BACK
            val ids = runCatching { cm.cameraIdList }.getOrDefault(emptyArray())
            val compatible = ids.filter { id ->
                runCatching { isBackwardCompatible(cm.getCameraCharacteristics(id)) }.getOrDefault(false)
            }
            val candidates = if (compatible.isNotEmpty()) compatible else ids.toList()
            val matching = candidates.filter { id ->
                runCatching { cm.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == wanted }.getOrDefault(false)
            }
            if (matching.isNotEmpty()) {
                if (!front && matching.contains("0")) return "0"
                return matching.first()
            }
            val fallback = candidates.firstOrNull()
            if (fallback != null) {
                Log.w(TAG, "Requested facing=${if (front) "front" else "back"} not found; falling back to camera id=$fallback")
            }
            return fallback
        }

        private fun pickOutputSize(cm: CameraManager, camId: String, targetW: Int, targetH: Int): Size {
            val defaultSize = Size(640, 480)
            val map: StreamConfigurationMap = runCatching {
                cm.getCameraCharacteristics(camId).get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
            }.getOrNull() ?: return defaultSize
            val sizes = map.getOutputSizes(ImageFormat.YUV_420_888)
                ?.filter { it.width >= 320 && it.height >= 240 && it.width <= 1920 && it.height <= 1080 && (it.width and 1) == 0 && (it.height and 1) == 0 }
                .orEmpty()
            if (sizes.isEmpty()) {
                Log.w(TAG, "No filtered YUV_420_888 sizes for id=$camId; using fallback 640x480")
                return defaultSize
            }
            val targetPixels = targetW.toLong() * targetH.toLong()
            val targetAspect = targetW.toDouble() / targetH.toDouble()
            return sizes.minByOrNull { s ->
                val aspectPenalty = abs(s.width.toDouble() / s.height.toDouble() - targetAspect) * 500_000.0
                val pixelDiff = abs(s.width.toLong() * s.height.toLong() - targetPixels).toDouble()
                pixelDiff + aspectPenalty
            } ?: defaultSize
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
