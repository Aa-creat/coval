package dev.coval.app.service

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import dev.coval.app.media.AndroidScreenCastEngine
import dev.coval.core.media.InputEventCodec
import org.json.JSONObject
import kotlin.math.hypot

/**
 * Tier 1 AccessibilityService enabling remote mouse/touch injection from paired Windows/Android peers
 * without requiring ADB or root privileges.
 */
class CovalAccessibilityService : AccessibilityService() {
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var isDestroyed = false
    private val pendingLatches = java.util.concurrent.CopyOnWriteArraySet<java.util.concurrent.CountDownLatch>()
    private var pointerDown = false
    private var downX = 0f
    private var downY = 0f
    private var lastX = 0f
    private var lastY = 0f
    private var downMonoMs = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) = Unit
    override fun onInterrupt() = Unit

    override fun onDestroy() {
        isDestroyed = true
        mainHandler.removeCallbacksAndMessages(null)
        pendingLatches.forEach { it.countDown() }
        pendingLatches.clear()
        if (instance === this) instance = null
        super.onDestroy()
    }

    private fun resolveCoords(
        payload: JSONObject,
        coordSpace: String,
        sw: Float,
        sh: Float,
        allowLegacyDxDy: Boolean = true
    ): Boolean {
        val x = payload.optDouble("x", Double.NaN)
        val y = payload.optDouble("y", Double.NaN)
        if (!allowLegacyDxDy && coordSpace.isEmpty() && !x.isNaN() && !y.isNaN() && x == 0.0 && y == 0.0) {
            return false
        }
        val resolved = InputEventCodec.resolveAbsoluteNorm(
            x = x,
            y = y,
            dx = if (allowLegacyDxDy) payload.optDouble("dx", Double.NaN) else Double.NaN,
            dy = if (allowLegacyDxDy) payload.optDouble("dy", Double.NaN) else Double.NaN,
            coordSpace = coordSpace.ifEmpty { null }
        ) ?: return false
        lastX = resolved.first * sw
        lastY = resolved.second * sh
        return true
    }

    private fun handleInput(payload: JSONObject) {
        val kind = payload.optString("kind")
        val coordSpace = payload.optString("coordSpace", "")
        val (w, h) = AndroidScreenCastEngine.getRealDisplaySize(this)
        val sw = w.coerceAtLeast(1).toFloat()
        val sh = h.coerceAtLeast(1).toFloat()

        when (kind) {
            "mouse_abs" -> {
                resolveCoords(payload, coordSpace, sw, sh)
            }
            "mouse_btn" -> {
                val button = InputEventCodec.normalizeMouseButton(payload.optInt("code", InputEventCodec.MOUSE_BUTTON_LEFT))
                val down = payload.optBoolean("down", false)
                resolveCoords(payload, coordSpace, sw, sh)
                if (button == InputEventCodec.MOUSE_BUTTON_RIGHT) {
                    if (!down) performGlobalAction(GLOBAL_ACTION_BACK)
                    return
                }
                if (down) {
                    pointerDown = true
                    downX = lastX
                    downY = lastY
                    downMonoMs = SystemClock.elapsedRealtime()
                } else if (pointerDown) {
                    pointerDown = false
                    val dist = hypot((lastX - downX).toDouble(), (lastY - downY).toDouble())
                    val elapsed = (SystemClock.elapsedRealtime() - downMonoMs).coerceIn(40L, 600L)
                    if (dist < 14.0) {
                        dispatchTap(downX, downY, elapsed.coerceAtMost(180L))
                    } else {
                        dispatchSwipe(downX, downY, lastX, lastY, elapsed.coerceIn(80L, 450L))
                    }
                }
            }
            "mouse_wheel" -> {
                resolveCoords(payload, coordSpace, sw, sh, allowLegacyDxDy = false)
                val dy = payload.optDouble("dy", 0.0).toFloat()
                if (dy == 0f) return
                val cx = if (lastX > 0f) lastX else sw * 0.5f
                val cy = if (lastY > 0f) lastY else sh * 0.5f
                val delta = (sh * 0.22f) * if (dy > 0f) 1f else -1f
                val targetY = (cy + delta).coerceIn(16f, sh - 16f)
                dispatchSwipe(cx, cy, cx, targetY, 180L)
            }
            "key_down" -> {
                when (payload.optInt("code", 0)) {
                    0x1B -> performGlobalAction(GLOBAL_ACTION_BACK) // Esc -> Back
                    0x24 -> performGlobalAction(GLOBAL_ACTION_HOME) // Home
                }
            }
            "release_all" -> pointerDown = false
        }
    }

    private fun dispatchTap(x: Float, y: Float, durationMs: Long) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        android.util.Log.i("CovalA11y", "dispatchTap x=$x y=$y dur=$durationMs")
        val path = Path().apply { moveTo(x, y) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs.coerceAtLeast(30L))
        dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }

    private fun dispatchSwipe(x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        android.util.Log.i("CovalA11y", "dispatchSwipe ($x1,$y1)->($x2,$y2) dur=$durationMs")
        val path = Path().apply {
            moveTo(x1, y1)
            lineTo(x2, y2)
        }
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs.coerceAtLeast(50L))
        dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }

    companion object {
        @Volatile
        private var instance: CovalAccessibilityService? = null

        fun isRunning(): Boolean = instance != null

        fun onRemoteInput(payload: JSONObject) {
            val svc = instance ?: return
            if (Looper.myLooper() == Looper.getMainLooper()) {
                svc.handleInput(payload)
            } else {
                svc.mainHandler.post { svc.handleInput(payload) }
            }
        }
    
        fun injectTextFallback(text: String): Boolean {
            val svc = instance ?: return false
            return runOnMainSync(svc) {
                val root = svc.rootInActiveWindow ?: return@runOnMainSync false
                var focused: AccessibilityNodeInfo? = null
                try {
                    focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return@runOnMainSync false
                    val args = Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text) }
                    focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
                } finally {
                    @Suppress("DEPRECATION") runCatching { focused?.recycle() }
                    @Suppress("DEPRECATION") runCatching { root.recycle() }
                }
            }
        }

        fun performPasteFallback(): Boolean {
            val svc = instance ?: return false
            return runOnMainSync(svc) {
                val root = svc.rootInActiveWindow ?: return@runOnMainSync false
                var focused: AccessibilityNodeInfo? = null
                try {
                    focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return@runOnMainSync false
                    focused.performAction(AccessibilityNodeInfo.ACTION_PASTE)
                } finally {
                    @Suppress("DEPRECATION") runCatching { focused?.recycle() }
                    @Suppress("DEPRECATION") runCatching { root.recycle() }
                }
            }
        }

        private fun runOnMainSync(svc: CovalAccessibilityService, block: () -> Boolean): Boolean {
            if (svc.isDestroyed) return false
            if (Looper.myLooper() == Looper.getMainLooper()) return runCatching(block).getOrDefault(false)
            val latch = java.util.concurrent.CountDownLatch(1)
            svc.pendingLatches.add(latch)
            if (svc.isDestroyed) {
                svc.pendingLatches.remove(latch)
                return false
            }
            var result = false
            val posted = svc.mainHandler.post {
                try {
                    if (!svc.isDestroyed) result = runCatching(block).getOrDefault(false)
                } finally {
                    latch.countDown()
                }
            }
            if (!posted) {
                svc.pendingLatches.remove(latch)
                return false
            }
            try {
                latch.await(1_000L, java.util.concurrent.TimeUnit.MILLISECONDS)
            } finally {
                svc.pendingLatches.remove(latch)
            }
            return result
        }
}
}
