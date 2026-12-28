package dev.coval.app.ime

import android.os.Build
import android.os.IBinder
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Tracks whether the remote Gboard callback Binder is in Android's Cached App Freezer (API 36+).
 * Never sends synchronous Binder transactions to a frozen process; holds a Latest-1 deferred slot
 * for oneway state/clipboard updates and flushes them as soon as the process unfreezes.
 */
class FrozenStateTracker(
    private val callbackExecutor: Executor
) {
    private val frozen = AtomicBoolean(false)
    private val unfreezeLatchRef = AtomicReference<CountDownLatch?>(null)
    private val latestDeferredTask = AtomicReference<Runnable?>(null)
    private var attachedBinder: IBinder? = null
    private var registeredCallback: Any? = null

    fun isFrozen(): Boolean = frozen.get()

    fun attach(binder: IBinder) {
        detach()
        attachedBinder = binder
        frozen.set(false)
        if (Build.VERSION.SDK_INT >= 36) {
            runCatching {
                val cb = IBinder.FrozenStateChangeCallback { _, state ->
                    val nowFrozen = state == IBinder.FrozenStateChangeCallback.STATE_FROZEN
                    onFrozenStateChanged(nowFrozen)
                }
                binder.addFrozenStateChangeCallback(callbackExecutor, cb)
                registeredCallback = cb
            }
        }
    }

    fun detach() {
        val binder = attachedBinder
        val cb = registeredCallback
        attachedBinder = null
        registeredCallback = null
        frozen.set(false)
        latestDeferredTask.set(null)
        unfreezeLatchRef.getAndSet(null)?.countDown()
        if (Build.VERSION.SDK_INT >= 36 && binder != null && cb is IBinder.FrozenStateChangeCallback) {
            runCatching { binder.removeFrozenStateChangeCallback(cb) }
        }
    }

    /** Visible for deterministic JVM unit tests without requiring Android API 36 runtime. */
    internal fun onFrozenStateChanged(nowFrozen: Boolean) {
        val wasFrozen = frozen.getAndSet(nowFrozen)
        if (nowFrozen) {
            unfreezeLatchRef.compareAndSet(null, CountDownLatch(1))
        } else if (wasFrozen) {
            unfreezeLatchRef.getAndSet(null)?.countDown()
            val pending = latestDeferredTask.getAndSet(null)
            if (pending != null) {
                callbackExecutor.execute { runCatching { pending.run() } }
            }
        }
    }

    /**
     * Waits up to [maxWaitMs] (default 800 ms) for an unfrozen state before issuing a sync Binder call.
     * Returns false if still frozen so the caller can safely fall back without risking ANR/freeze-deadlock.
     */
    fun awaitUnfrozenForSync(maxWaitMs: Long = MAX_SYNC_WAIT_MS): Boolean {
        if (!frozen.get()) return true
        val latch = unfreezeLatchRef.get() ?: return !frozen.get()
        runCatching { latch.await(maxWaitMs.coerceIn(0L, MAX_SYNC_WAIT_MS), TimeUnit.MILLISECONDS) }
        return !frozen.get()
    }

    /**
     * Runs [task] immediately if unfrozen; otherwise stores it in the Latest-1 slot to run once unfrozen.
     */
    fun runOrDeferLatest(task: Runnable): Boolean {
        if (!frozen.get()) {
            task.run()
            return true
        }
        latestDeferredTask.set(task)
        // Re-check in case unfreeze raced with set()
        if (!frozen.get()) {
            val raced = latestDeferredTask.getAndSet(null)
            if (raced != null) {
                raced.run()
                return true
            }
        }
        return false
    }

    companion object {
        const val MAX_SYNC_WAIT_MS = 800L
    }
}
