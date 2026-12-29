package dev.coval.app.ime

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

/**
 * Single exported Binder Service bridging Aa-creat/Gboard-patches (PROTO_V1) to Coval.
 * Enforces live single-signer SHA-256 certificate pinning on every transaction, API 36+ Freezer
 * state tracking, and unlink-after-open cacheDir temp file PFD transfer with strict close().
 */
class CovalGboardBridgeService : Service() {
    private val binderStub = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code == INTERFACE_TRANSACTION) {
                reply?.writeString(CovalGboardBridgeContract.DESCRIPTOR_HOST)
                return true
            }
            if (code == CovalGboardBridgeContract.TX_PAIR_HANDSHAKE) {
                return handlePairHandshakeTx(data, reply)
            }
            if (!CovalGboardBridgeSecurity.verifyPairedCaller(applicationContext, getCallingUid())) {
                reply?.writeNoException()
                if (code == CovalGboardBridgeContract.TX_HELLO) {
                    reply?.writeInt(0)
                }
                return true
            }
            return when (code) {
                CovalGboardBridgeContract.TX_HELLO -> {
                    data.enforceInterface(CovalGboardBridgeContract.DESCRIPTOR_HOST)
                    val clientProto = data.readInt()
                    val clientCaps = data.readInt()
                    val clientPkg = data.readString().orEmpty()
                    clientCapabilities = clientCaps
                    connectedClientPkg = clientPkg
                    reply?.writeNoException()
                    reply?.writeInt(
                        if (clientProto == CovalGboardBridgeContract.PROTO_VERSION) {
                            CovalGboardBridgeContract.PROTO_VERSION
                        } else 0
                    )
                    true
                }
                CovalGboardBridgeContract.TX_REGISTER_CALLBACK -> {
                    data.enforceInterface(CovalGboardBridgeContract.DESCRIPTOR_HOST)
                    val cb = data.readStrongBinder()
                    attachCallback(cb)
                    reply?.writeNoException()
                    true
                }
                CovalGboardBridgeContract.TX_REPORT_IME_STATE -> {
                    data.enforceInterface(CovalGboardBridgeContract.DESCRIPTOR_HOST)
                    val focused = data.readInt() != 0
                    val inputType = data.readInt()
                    val imeOptions = data.readInt()
                    val privacyBlocked = data.readInt() != 0
                    RemoteImeRouter.onLocalImeStateChanged(focused, inputType, imeOptions, privacyBlocked)
                    true
                }
                CovalGboardBridgeContract.TX_PUSH_LOCAL_TEXT -> {
                    data.enforceInterface(CovalGboardBridgeContract.DESCRIPTOR_HOST)
                    val text = data.readString().orEmpty()
                    val ts = data.readLong()
                    if (text.isNotEmpty() && text.length <= CovalGboardBridgeContract.MAX_CLIPBOARD_TEXT_CHARS) {
                        RemoteImeRouter.onLocalGboardClipboardText(applicationContext, text, ts)
                    }
                    true
                }
                CovalGboardBridgeContract.TX_PUSH_LOCAL_IMAGE -> {
                    data.enforceInterface(CovalGboardBridgeContract.DESCRIPTOR_HOST)
                    val mimeType = data.readString().orEmpty().ifBlank { "image/png" }
                    val sizeBytes = data.readLong()
                    val ts = data.readLong()
                    @Suppress("DEPRECATION")
                    val pfd = data.readParcelable<ParcelFileDescriptor>(ParcelFileDescriptor::class.java.classLoader)
                    if (pfd != null) {
                        imageIoExecutor.execute {
                            readAndDispatchLocalImage(pfd, mimeType, sizeBytes, ts)
                        }
                    }
                    true
                }
                CovalGboardBridgeContract.TX_UNPAIR -> {
                    data.enforceInterface(CovalGboardBridgeContract.DESCRIPTOR_HOST)
                    detachCallback()
                    CovalGboardBridgeSecurity.unpair(applicationContext)
                    true
                }
                else -> super.onTransact(code, data, reply, flags)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        serviceContextRef.set(applicationContext)
        CovalGboardBridgeSecurity.init(applicationContext)
    }

    override fun onBind(intent: Intent?): IBinder? {
        if (intent?.action != CovalGboardBridgeContract.COVAL_BIND_ACTION) return null
        return binderStub
    }

    override fun onDestroy() {
        detachCallback()
        super.onDestroy()
    }

    private fun handlePairHandshakeTx(data: Parcel, reply: Parcel?): Boolean {
        data.enforceInterface(CovalGboardBridgeContract.DESCRIPTOR_HOST)
        val proto = data.readInt()
        val pkg = data.readString().orEmpty()
        val clientNonce = data.createByteArray() ?: ByteArray(0)
        val pairCb = data.readStrongBinder()
        if (proto != CovalGboardBridgeContract.PROTO_VERSION || pairCb == null) {
            reply?.writeNoException()
            reply?.writeInt(CovalGboardBridgeContract.STATUS_INVALID_ARGUMENT)
            reply?.writeByteArray(ByteArray(0))
            return true
        }
        val (status, hostNonce) = CovalGboardBridgeSecurity.handlePairHandshake(
            context = applicationContext,
            callingUid = Binder.getCallingUid(),
            claimedPkg = pkg,
            clientNonce = clientNonce,
            pairCallback = pairCb
        )
        reply?.writeNoException()
        reply?.writeInt(status)
        reply?.writeByteArray(hostNonce)
        return true
    }

    private fun readAndDispatchLocalImage(
        pfd: ParcelFileDescriptor,
        mimeType: String,
        declaredSize: Long,
        timestampMs: Long
    ) {
        try {
            if (declaredSize <= 0L || declaredSize > CovalGboardBridgeContract.MAX_CLIPBOARD_IMAGE_BYTES) return
            val deadline = SystemClock.elapsedRealtime() + CovalGboardBridgeContract.IMAGE_IO_TIMEOUT_MS
            val out = ByteArrayOutputStream(declaredSize.toInt().coerceAtMost(512 * 1024))
            val buf = ByteArray(16 * 1024)
            FileInputStream(pfd.fileDescriptor).use { fis ->
                while (true) {
                    if (SystemClock.elapsedRealtime() > deadline) return
                    val n = fis.read(buf)
                    if (n < 0) break
                    if (out.size() + n > CovalGboardBridgeContract.MAX_CLIPBOARD_IMAGE_BYTES) return
                    out.write(buf, 0, n)
                }
            }
            val bytes = out.toByteArray()
            if (bytes.isNotEmpty()) {
                RemoteImeRouter.onLocalGboardClipboardImage(applicationContext, bytes, mimeType, timestampMs)
            }
        } catch (_: Exception) {
        } finally {
            runCatching { pfd.close() }
        }
    }

    companion object {
        private val ioExecutor = Executors.newSingleThreadExecutor()
        private val imageIoExecutor = Executors.newCachedThreadPool()
        private val frozenTracker = FrozenStateTracker(ioExecutor)
        private val callbackLock = Any()
        private val callbackRef = AtomicReference<IBinder?>(null)
        private val serviceContextRef = AtomicReference<android.content.Context?>(null)
        private val deathRecipientRef = AtomicReference<IBinder.DeathRecipient?>(null)
        @Volatile var clientCapabilities: Int = 0
            private set
        @Volatile var connectedClientPkg: String = ""
            private set

        fun isBridgeReady(): Boolean {
            val cb = callbackRef.get() ?: return false
            return CovalGboardBridgeSecurity.isPaired() && cb.isBinderAlive
        }

        private fun attachCallback(cb: IBinder?) {
            synchronized(callbackLock) {
                detachCallbackLocked()
                if (cb == null || !cb.isBinderAlive) return
                val dr = IBinder.DeathRecipient { detachCallback() }
                if (runCatching { cb.linkToDeath(dr, 0) }.isFailure) return
                deathRecipientRef.set(dr)
                callbackRef.set(cb)
                frozenTracker.attach(cb)
                CovalGboardBridgeSecurity.setBridgeConnected(true)
            }
        }

        fun detachCallback() {
            synchronized(callbackLock) { detachCallbackLocked() }
        }

        private fun detachCallbackLocked() {
            val prev = callbackRef.getAndSet(null)
            val dr = deathRecipientRef.getAndSet(null)
            if (prev != null && dr != null) {
                runCatching { prev.unlinkToDeath(dr, 0) }
            }
            frozenTracker.detach()
            CovalGboardBridgeSecurity.setBridgeConnected(false)
        }

        fun commitText(text: String, inputSeq: Long): Int {
            val cb = callbackRef.get() ?: return CovalGboardBridgeContract.STATUS_NO_INPUT_CONNECTION
            if (!frozenTracker.awaitUnfrozenForSync()) return CovalGboardBridgeContract.STATUS_NO_INPUT_CONNECTION
            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            return try {
                data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_CALLBACK)
                data.writeString(text)
                data.writeLong(inputSeq)
                cb.transact(CovalGboardBridgeContract.CB_COMMIT_TEXT, data, reply, 0)
                reply.readException()
                reply.readInt()
            } catch (_: Exception) {
                CovalGboardBridgeContract.STATUS_INTERNAL_ERROR
            } finally {
                data.recycle()
                reply.recycle()
            }
        }

        fun dispatchKey(logicalKey: Int, modifiers: Int, inputSeq: Long): Int {
            val cb = callbackRef.get() ?: return CovalGboardBridgeContract.STATUS_NO_INPUT_CONNECTION
            if (!frozenTracker.awaitUnfrozenForSync()) return CovalGboardBridgeContract.STATUS_NO_INPUT_CONNECTION
            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            return try {
                data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_CALLBACK)
                data.writeInt(logicalKey)
                data.writeInt(modifiers)
                data.writeLong(inputSeq)
                cb.transact(CovalGboardBridgeContract.CB_DISPATCH_KEY, data, reply, 0)
                reply.readException()
                reply.readInt()
            } catch (_: Exception) {
                CovalGboardBridgeContract.STATUS_INTERNAL_ERROR
            } finally {
                data.recycle()
                reply.recycle()
            }
        }

        fun performEditorAction(editorAction: Int, inputSeq: Long): Int {
            val cb = callbackRef.get() ?: return CovalGboardBridgeContract.STATUS_NO_INPUT_CONNECTION
            if (!frozenTracker.awaitUnfrozenForSync()) return CovalGboardBridgeContract.STATUS_NO_INPUT_CONNECTION
            val data = Parcel.obtain()
            val reply = Parcel.obtain()
            return try {
                data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_CALLBACK)
                data.writeInt(editorAction)
                data.writeLong(inputSeq)
                cb.transact(CovalGboardBridgeContract.CB_PERFORM_EDITOR_ACTION, data, reply, 0)
                reply.readException()
                reply.readInt()
            } catch (_: Exception) {
                CovalGboardBridgeContract.STATUS_INTERNAL_ERROR
            } finally {
                data.recycle()
                reply.recycle()
            }
        }

        fun applyRemoteTextClip(text: String, clipSeq: Long, onApplied: ((Boolean) -> Unit)? = null): Boolean {
            val cb = callbackRef.get() ?: return false
            frozenTracker.runOrDeferLatest(FrozenStateTracker.Slot.CLIPBOARD) {
                val data = Parcel.obtain()
                var ok = false
                try {
                    data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_CALLBACK)
                    data.writeString(text)
                    data.writeLong(clipSeq)
                    ok = cb.transact(CovalGboardBridgeContract.CB_APPLY_REMOTE_TEXT_CLIP, data, null, IBinder.FLAG_ONEWAY)
                } catch (_: Exception) {
                } finally {
                    data.recycle()
                    onApplied?.invoke(ok)
                }
            }
            return true
        }

        fun applyRemoteImageClip(bytes: ByteArray, mimeType: String, clipSeq: Long, onApplied: ((Boolean) -> Unit)? = null): Boolean {
            val cb = callbackRef.get() ?: return false
            val ctx = serviceContextRef.get() ?: return false
            if (bytes.isEmpty() || bytes.size > CovalGboardBridgeContract.MAX_CLIPBOARD_IMAGE_BYTES) return false
            frozenTracker.runOrDeferLatest(FrozenStateTracker.Slot.CLIPBOARD) {
                var pfd: ParcelFileDescriptor? = null
                val data = Parcel.obtain()
                var ok = false
                try {
                    pfd = createUnlinkedReadOnlyPfd(ctx, bytes)
                    data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_CALLBACK)
                    data.writeString(mimeType)
                    data.writeLong(clipSeq)
                    if (pfd != null) {
                        data.writeInt(1)
                        data.writeParcelable(pfd, 0)
                    } else {
                        data.writeInt(0)
                    }
                    ok = cb.transact(CovalGboardBridgeContract.CB_APPLY_REMOTE_IMAGE_CLIP, data, null, IBinder.FLAG_ONEWAY)
                } catch (_: Exception) {
                } finally {
                    data.recycle()
                    runCatching { pfd?.close() }
                    onApplied?.invoke(ok)
                }
            }
            return true
        }

        fun updateHideLease(hideUntilMonoMs: Long) {
            val cb = callbackRef.get() ?: return
            frozenTracker.runOrDeferLatest(FrozenStateTracker.Slot.HIDE_LEASE) {
                val data = Parcel.obtain()
                try {
                    data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_CALLBACK)
                    data.writeLong(hideUntilMonoMs)
                    cb.transact(CovalGboardBridgeContract.CB_UPDATE_HIDE_LEASE, data, null, IBinder.FLAG_ONEWAY)
                } catch (_: Exception) {
                } finally {
                    data.recycle()
                }
            }
        }

        fun resetImeSession() {
            val cb = callbackRef.get() ?: return
            val data = Parcel.obtain()
            try {
                data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_CALLBACK)
                cb.transact(CovalGboardBridgeContract.CB_RESET_IME_SESSION, data, null, IBinder.FLAG_ONEWAY)
            } catch (_: Exception) {
            } finally {
                data.recycle()
            }
        }

        /**
         * Unlink-after-open cacheDir temp file PFD transfer: zero leftover files even on crash.
         */
        private fun createUnlinkedReadOnlyPfd(context: android.content.Context, bytes: ByteArray): ParcelFileDescriptor? {
            val tmp = File.createTempFile("coval_clip_", ".bin", context.cacheDir)
            return try {
                FileOutputStream(tmp).use { it.write(bytes) }
                val pfd = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY)
                tmp.delete()
                pfd
            } catch (_: Exception) {
                tmp.delete()
                null
            }
        }
    }
}
