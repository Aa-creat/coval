package dev.coval.app.service

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.DocumentsContract
import android.util.Base64
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

data class DeviceClipboardState(val deviceKey: String, val deviceName: String, val preview: String, val fullText: String, val timeText: String, val createdAtMs: Long = System.currentTimeMillis(), val imageBytes: ByteArray? = null, val createdAtMonoMs: Long = SystemClock.elapsedRealtime())
data class RemoteVfsEntry(val name: String, val posixPath: String, val isDirectory: Boolean, val sizeBytes: Long, val modifiedMs: Long = 0L)
data class RemoteVfsListPage(val ok: Boolean, val entries: List<RemoteVfsEntry>, val nextCursor: Int, val hasMore: Boolean)
data class RemoteVfsStat(val ok: Boolean, val exists: Boolean, val isDirectory: Boolean, val sizeBytes: Long, val modifiedMs: Long)
data class RemoteVfsReadChunk(val ok: Boolean, val eof: Boolean, val totalSize: Long, val data: ByteArray, val error: String?)

object AndroidSynergyHub {
    const val DOCUMENTS_AUTHORITY = "dev.coval.app.documents"
    const val MAX_READ_CHUNK_BYTES = 1024 * 1024
    private const val MAX_INLINE_CLIP_BYTES = 64 * 1024
    private const val VFS_TIMEOUT_MS = 8_000L
    private const val MAX_LIST_PAGES = 200

    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newCachedThreadPool()
    private val msgSeq = AtomicLong(1)
    private val activeSenders = ConcurrentHashMap<String, (String) -> Unit>()
    private val pendingVfsList = ConcurrentHashMap<String, CompletableFuture<RemoteVfsListPage>>()
    private val pendingVfsStat = ConcurrentHashMap<String, CompletableFuture<RemoteVfsStat>>()
    private val pendingVfsRead = ConcurrentHashMap<String, CompletableFuture<RemoteVfsReadChunk>>()
    private val pendingVfsMutate = ConcurrentHashMap<String, CompletableFuture<Boolean>>()
    private val vfsEntryMetaCache = ConcurrentHashMap<String, RemoteVfsEntry>()

    @Volatile private var appContext: Context? = null
    @Volatile private var clipListenerRegistered = false
    @Volatile private var lastSyncedClipHash: String = ""
    private val syncedClipHashes = LinkedHashSet<String>()
    private const val CLIP_PREF_NAME = "coval_clipboard_sync"
    private const val KEY_LAST_SYNCED_HASH = "last_synced_hash"

    private val clipItemsList = ArrayList<DeviceClipboardState>()
    private val _deviceClipboards = MutableStateFlow<List<DeviceClipboardState>>(emptyList())
    val deviceClipboards: StateFlow<List<DeviceClipboardState>> = _deviceClipboards.asStateFlow()

    private val _onlinePeerIds = MutableStateFlow<Set<String>>(emptySet())
    val onlinePeerIds: StateFlow<Set<String>> = _onlinePeerIds.asStateFlow()

    fun init(context: Context) {
        val ctx = context.applicationContext
        appContext = ctx
        dev.coval.app.security.AndroidDeviceInfo.init(ctx); dev.coval.app.ime.CovalGboardBridgeSecurity.init(ctx)
        if (lastSyncedClipHash.isEmpty()) {
            val saved = ctx.getSharedPreferences(CLIP_PREF_NAME, Context.MODE_PRIVATE)
                .getString(KEY_LAST_SYNCED_HASH, "").orEmpty()
            if (saved.isNotEmpty()) markClipHashSynced(ctx, saved, persist = false)
        }
        if (!clipListenerRegistered) {
            clipListenerRegistered = true
            AndroidScreenshotObserver.start(ctx)
            mainHandler.post {
                runCatching {
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@runCatching
                    cm.addPrimaryClipChangedListener { autoSyncSystemClipboard(ctx) }
                    captureAndOptionallyPushClipboard(ctx, targetSender = null)
                }
            }
        }
    }

    fun getAppContext(): Context? = appContext
    fun registerSender(peerId: String, sender: (String) -> Unit) {
        activeSenders[peerId] = sender; _onlinePeerIds.value = activeSenders.keys.toSet(); notifyDocumentsRootsChanged()
        appContext?.let { ctx -> mainHandler.post { captureAndOptionallyPushClipboard(ctx, targetSender = sender) } }
        CovalNotificationListenerService.syncActiveNotificationsSnapshot()
    }

    fun unregisterSender(peerId: String, sender: (String) -> Unit) {
        activeSenders.remove(peerId, sender); _onlinePeerIds.value = activeSenders.keys.toSet(); dev.coval.app.ime.RemoteImeRouter.onPeerDisconnected(peerId); notifyDocumentsRootsChanged()
    }
    fun sendRawControl(peerId: String, json: String): Boolean = activeSenders[peerId]?.let { sender -> ioExecutor.execute { runCatching { sender(json) } }; true } ?: false
    fun sendControlToPeer(peerId: String, type: String, payload: JSONObject) { activeSenders[peerId]?.let { s -> val f = buildEnvelope(type, payload); ioExecutor.execute { runCatching { s(f) } } } }
    fun broadcastControlToOnlinePeers(type: String, payload: JSONObject) { if (activeSenders.isEmpty()) return; val f = buildEnvelope(type, payload); val t = activeSenders.values.toList(); ioExecutor.execute { t.forEach { s -> runCatching { s(f) } } } }
    fun publishLocalTextFromBridge(context: Context, text: String, clipSeq: Long) { if (activeSenders.isEmpty() || isBlockedSensitive(text)) return; val h = sha256Hex(text.replace("\r\n", "\n")); if (isClipHashAlreadySynced(h)) return; markClipHashSynced(context, h, true); recordDedupClipboard(h, dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context), text); val p = JSONObject().put("text", text).put("sha256", h).put("sourceDeviceName", dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context)).put("sourcePeerId", dev.coval.app.security.AndroidIdentityStore.loadOrCreate().deviceId).put("clipSeq", clipSeq).put("isSensitive", false); broadcastControlToOnlinePeers("clipboard_push", p) }

    fun refreshTrustedPeerMetadata(peerId: String, deviceName: String, platform: String, host: String, port: Int) {
        val ctx = appContext ?: return
        if (dev.coval.app.security.AndroidTrustStore.loadAll(ctx).any { it.deviceId == peerId }) {
            dev.coval.app.security.AndroidTrustStore.saveOrUpdate(ctx, dev.coval.app.security.TrustedPeer(peerId, deviceName, platform, host, port))
            notifyDocumentsRootsChanged()
        }
    }

    private fun notifyDocumentsRootsChanged() { appContext?.let { ctx -> runCatching { ctx.contentResolver.notifyChange(DocumentsContract.buildRootsUri(DOCUMENTS_AUTHORITY), null) } } }

    fun handleIncomingControl(peerId: String, peerName: String, env: JSONObject, replySender: (String) -> Unit) {
        val replyTo = env.optString("replyTo", "")
        when (env.optString("type")) {
            "clipboard_push" -> handleIncomingClipboard(peerId, peerName, env.optJSONObject("payload") ?: return)
            "notification_event" -> AndroidNotificationStore.handleIncoming(peerId, peerName, env.optJSONObject("payload") ?: return)
            "notification_action" -> env.optJSONObject("payload")?.let { p -> CovalNotificationListenerService.performRemoteAction(p.optString("key"), p.optString("action"), p.optString("replyText").takeIf { it.isNotBlank() }) }
            "rtc_signal" -> env.optJSONObject("payload")?.let { dev.coval.app.media.AndroidMediaSessionHub.handleIncomingRtcSignal(peerId, it, replySender) }
            "input_event" -> env.optJSONObject("payload")?.let { dev.coval.app.media.AndroidMediaSessionHub.handleIncomingInputEvent(peerId, it) }
            "ime_commit", "ime_key", "ime_action", "ime_reset", "clipboard_ack" -> env.optJSONObject("payload")?.let { dev.coval.app.ime.RemoteImeRouter.handleIncomingImeControl(peerId, env.optString("type"), it) }
            "vfs_list" -> handleIncomingVfsList(env, replySender)
            "vfs_list_result" -> pendingVfsList.remove(replyTo)?.complete(parseVfsListResult(env.optJSONObject("payload")))
            "vfs_stat" -> handleIncomingVfsStat(env, replySender)
            "vfs_stat_result" -> pendingVfsStat.remove(replyTo)?.complete(parseVfsStatResult(env.optJSONObject("payload")))
            "vfs_read" -> handleIncomingVfsRead(env, replySender)
            "vfs_read_result" -> pendingVfsRead.remove(replyTo)?.complete(parseVfsReadResult(env.optJSONObject("payload")))
            "vfs_mutate" -> handleIncomingVfsMutate(env, replySender)
            "vfs_mutate_result" -> pendingVfsMutate.remove(replyTo)?.complete(env.optJSONObject("payload")?.optBoolean("ok", false) == true)
        }
    }

    private fun readSafeClipboardText(context: Context): String? {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return null
        val clip = runCatching { cm.primaryClip }.getOrNull() ?: return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            clip.description?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
        ) return null
        if (clip.itemCount == 0) return null
        val text = runCatching { clip.getItemAt(0).coerceToText(context)?.toString() }.getOrNull().orEmpty()
        if (text.isBlank() || isBlockedSensitive(text) || text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return null
        return text
    }

    fun autoSyncSystemClipboard(context: Context) {
        if (activeSenders.isEmpty()) return
        val clip = runCatching { (context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager)?.primaryClip }.getOrNull()
        if (AndroidClipboardImageHelper.tryPushImageClipAsync(context, clip, ioExecutor)) return
        val text = readSafeClipboardText(context) ?: return
        val hash = sha256Hex(text.replace("\r\n", "\n"))
        if (isClipHashAlreadySynced(hash)) return
        markClipHashSynced(context, hash, persist = true)
        recordDedupClipboard(hash, dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context), text)
        broadcastClipboardInternal(text, hash)
    }

    private fun captureAndOptionallyPushClipboard(context: Context, targetSender: ((String) -> Unit)?) {
        val text = readSafeClipboardText(context) ?: return
        val hash = sha256Hex(text.replace("\r\n", "\n"))
        val name = dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context)
        recordDedupClipboard(hash, name, text)
        if (targetSender == null || isClipHashAlreadySynced(hash)) return
        val payload = JSONObject().apply { put("text", text); put("sha256", hash); put("sourceDeviceName", name); put("isSensitive", false); put("historySync", true) }
        ioExecutor.execute { runCatching { targetSender(buildEnvelope("clipboard_push", payload)) } }
    }

    fun sendCurrentSystemClipboard(context: Context): String {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return "无法访问系统剪贴板"
        val clip = cm.primaryClip ?: return "当前剪贴板为空"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            clip.description?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
        ) return "已拦截敏感密码类剪贴板内容"
        if (clip.itemCount == 0) return "当前剪贴板为空"
        val imgRef = AndroidClipboardImageHelper.findImageClipUri(context, clip)
        if (imgRef != null) {
            if (activeSenders.isEmpty()) return "当前无在线设备"
            AndroidClipboardImageHelper.pushImageUriAsync(context, imgRef.first, imgRef.second, ioExecutor)
            return "正在后台同步图片至 ${activeSenders.size} 台在线设备"
        }
        val text = clip.getItemAt(0).coerceToText(context)?.toString().orEmpty()
        if (text.isBlank()) return "内容为空，未发送"
        if (isBlockedSensitive(text)) return "已拦截私钥/敏感内容"
        if (text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return "文本超过 64 KB 上限"
        if (activeSenders.isEmpty()) return "当前无在线设备"
        val hash = sha256Hex(text.replace("\r\n", "\n"))
        markClipHashSynced(context, hash, persist = true)
        recordDedupClipboard(hash, dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context), text)
        val count = broadcastClipboardInternal(text, hash)
        return "已同步至 $count 台在线设备"
    }

    internal fun publishLocalImageClipboard(context: Context, bytes: ByteArray, buildPayload: (String, String) -> JSONObject?) {
        val hash = sha256BytesHex(bytes); if (isClipHashAlreadySynced(hash)) return
        val devName = dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context)
        val payload = buildPayload(hash, devName) ?: return
        markClipHashSynced(context, hash, persist = true)
        recordDedupClipboard(hash, devName, "[图片]", bytes); if (activeSenders.isEmpty()) return
        val frame = buildEnvelope("clipboard_push", payload)
        val targets = activeSenders.values.toList(); ioExecutor.execute { targets.forEach { send -> runCatching { send(frame) } } }
    }

    private fun broadcastClipboardInternal(text: String, hash: String): Int {
        val payload = JSONObject().apply { put("text", text); put("sha256", hash); put("sourceDeviceName", dev.coval.app.security.AndroidDeviceInfo.getDeviceName()); put("isSensitive", false) }
        val frame = buildEnvelope("clipboard_push", payload); val targets = activeSenders.values.toList()
        ioExecutor.execute { targets.forEach { send -> runCatching { send(frame) } } }
        return targets.size
    }

    fun getCachedVfsEntry(peerId: String, posixPath: String): RemoteVfsEntry? =
        vfsEntryMetaCache["$peerId:${normalizeSafePosixPath(posixPath)}"]

    fun requestRemoteVfsListBlocking(peerId: String, rawPath: String): List<RemoteVfsEntry>? {
        val sender = activeSenders[peerId] ?: return null
        val safePath = normalizeSafePosixPath(rawPath)
        val merged = ArrayList<RemoteVfsEntry>()
        var cursor = 0
        for (pageIdx in 0 until MAX_LIST_PAGES) {
            val reqId = "vl-%08d".format(Locale.US, msgSeq.incrementAndGet())
            val future = CompletableFuture<RemoteVfsListPage>()
            pendingVfsList[reqId] = future
            val reqPayload = JSONObject().apply {
                put("path", safePath)
                put("cursor", cursor)
                put("limit", AndroidLocalVfsHandler.DEFAULT_LIST_PAGE_SIZE)
            }
            val frame = buildEnvelope("vfs_list", reqPayload, explicitId = reqId)
            val page = try {
                sender(frame)
                future.get(VFS_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                return if (merged.isNotEmpty()) merged else null
            } finally {
                pendingVfsList.remove(reqId)
            }
            if (!page.ok) return if (merged.isNotEmpty()) merged else null
            merged.addAll(page.entries)
            if (vfsEntryMetaCache.size > 4096) vfsEntryMetaCache.clear()
            page.entries.forEach { e -> vfsEntryMetaCache["$peerId:${e.posixPath}"] = e }
            if (!page.hasMore || page.nextCursor <= cursor || page.entries.isEmpty()) break
            cursor = page.nextCursor
        }
        return merged
    }

    fun requestRemoteVfsStatBlocking(peerId: String, rawPath: String): RemoteVfsStat? {
        val sender = activeSenders[peerId] ?: return null
        val safePath = normalizeSafePosixPath(rawPath)
        val reqId = "vs-%08d".format(Locale.US, msgSeq.incrementAndGet())
        val future = CompletableFuture<RemoteVfsStat>()
        pendingVfsStat[reqId] = future
        val frame = buildEnvelope("vfs_stat", JSONObject().put("path", safePath), explicitId = reqId)
        return try {
            sender(frame)
            val st = future.get(VFS_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            if (st.ok && st.exists) {
                val name = if (safePath == "/") "/" else safePath.substringAfterLast('/')
                vfsEntryMetaCache["$peerId:$safePath"] = RemoteVfsEntry(name, safePath, st.isDirectory, st.sizeBytes, st.modifiedMs)
            }
            st
        } catch (_: Exception) {
            null
        } finally {
            pendingVfsStat.remove(reqId)
        }
    }

    fun requestRemoteVfsReadBlocking(peerId: String, rawPath: String, offset: Long, length: Int): RemoteVfsReadChunk? {
        val sender = activeSenders[peerId] ?: return null
        val safePath = normalizeSafePosixPath(rawPath)
        val reqId = "vr-%08d".format(Locale.US, msgSeq.incrementAndGet())
        val future = CompletableFuture<RemoteVfsReadChunk>()
        pendingVfsRead[reqId] = future
        val payload = JSONObject().apply {
            put("path", safePath)
            put("offset", offset)
            put("length", length.coerceIn(1, MAX_READ_CHUNK_BYTES))
        }
        val frame = buildEnvelope("vfs_read", payload, explicitId = reqId)
        return try {
            sender(frame)
            future.get(VFS_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            null
        } finally {
            pendingVfsRead.remove(reqId)
        }
    }

    fun requestRemoteVfsMutateBlocking(peerId: String, op: String, rawPath: String, targetPath: String? = null, offset: Long = 0L, data: ByteArray? = null, truncate: Boolean = false): Boolean {
        val sender = activeSenders[peerId] ?: return false
        val reqId = "vm-%08d".format(Locale.US, msgSeq.incrementAndGet())
        val future = CompletableFuture<Boolean>()
        pendingVfsMutate[reqId] = future
        val payload = JSONObject().apply {
            put("op", op)
            put("path", normalizeSafePosixPath(rawPath))
            if (targetPath != null) put("targetPath", normalizeSafePosixPath(targetPath))
            if (offset > 0L) put("offset", offset)
            if (data != null) put("dataB64", Base64.encodeToString(data, Base64.NO_WRAP))
            if (truncate) put("truncate", true)
        }
        val frame = buildEnvelope("vfs_mutate", payload, explicitId = reqId)
        return try {
            sender(frame)
            future.get(VFS_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            false
        } finally {
            pendingVfsMutate.remove(reqId)
        }
    }

    fun broadcastNotificationEvent(payload: JSONObject) {
        if (activeSenders.isEmpty()) return
        val frame = buildEnvelope("notification_event", payload)
        val targets = activeSenders.values.toList()
        ioExecutor.execute { targets.forEach { send -> runCatching { send(frame) } } }
    }

    fun sendNotificationAction(peerId: String, key: String, action: String, replyText: String? = null) {
        if (action == "dismiss") AndroidNotificationStore.removeLocal(peerId, key)
        val sender = activeSenders[peerId] ?: return
        val payload = JSONObject().apply { put("key", key); put("action", action); if (!replyText.isNullOrBlank()) put("replyText", replyText) }
        val frame = buildEnvelope("notification_action", payload)
        ioExecutor.execute { runCatching { sender(frame) } }
    }

    private fun handleIncomingClipboard(peerId: String, peerName: String, payload: JSONObject) {
        if (payload.optBoolean("isSensitive", false)) return
        val historySync = payload.optBoolean("historySync", false)
        val source = payload.optString("sourceDeviceName").ifBlank { peerName }; val clipSeq = payload.optLong("clipSeq", 0L); val imgMime = payload.optString("mimeType").ifBlank { payload.optString("imageMime", "image/png") }
        val blobPath = payload.optString("blobPath", "")
        if (blobPath.isNotEmpty()) {
            val blobSize = payload.optLong("blobSize", 0L).coerceIn(1L, 20L * 1024L * 1024L)
            ioExecutor.execute {
                val bytes = AndroidClipboardImageHelper.readRemoteBlobBlocking(peerId, blobPath, blobSize) ?: return@execute
                val hash = sha256BytesHex(bytes)
                recordDedupClipboard(hash, source, "[图片]", bytes)
                val ctx = appContext
                ctx?.let { markClipHashSynced(it, hash, persist = false) }
                if (!historySync) applyIncomingImage(peerId, ctx, bytes, imgMime, hash, clipSeq)
            }
            return
        }
        val imgB64 = payload.optString("imageB64", "")
        if (imgB64.isNotEmpty()) {
            val bytes = runCatching { Base64.decode(imgB64, Base64.DEFAULT) }.getOrNull() ?: return
            if (bytes.isEmpty() || bytes.size > 2 * 1024 * 1024) return
            val hash = sha256BytesHex(bytes)
            recordDedupClipboard(hash, source, "[图片]", bytes)
            val ctx = appContext
            ctx?.let { markClipHashSynced(it, hash, persist = false) }
            if (!historySync) applyIncomingImage(peerId, ctx, bytes, imgMime, hash, clipSeq)
            return
        }
        val text = payload.optString("text", "")
        if (text.isEmpty() || isBlockedSensitive(text) || text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return
        val hash = sha256Hex(text.replace("\r\n", "\n"))
        recordDedupClipboard(hash, source, text)
        val alreadySynced = isClipHashAlreadySynced(hash)
        val ctx = appContext ?: return
        markClipHashSynced(ctx, hash, persist = !historySync)
        if (alreadySynced || historySync) return
        if (dev.coval.app.ime.RemoteImeRouter.onRemoteClipboardTextReceived(peerId, text, clipSeq)) return
        mainHandler.post { val ok = runCatching { (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager)?.setPrimaryClip(ClipData.newPlainText("Coval", text)) != null }.getOrDefault(false); if (clipSeq > 0L) sendControlToPeer(peerId, "clipboard_ack", JSONObject().put("clipSeq", clipSeq).put("applied", ok)) }
    }

    private fun applyIncomingImage(peerId: String, ctx: Context?, bytes: ByteArray, imgMime: String, hash: String, clipSeq: Long) {
        if (ctx != null) {
            mainHandler.post {
                val ok = AndroidClipboardImageHelper.writeRemoteImageToSystemClipboard(ctx, bytes, imgMime, hash, clipSeq)
                if (ok && clipSeq > 0L) sendControlToPeer(peerId, "clipboard_ack", JSONObject().apply { put("clipSeq", clipSeq); put("applied", true) })
                else if (!ok) dev.coval.app.ime.RemoteImeRouter.onRemoteClipboardImageReceived(peerId, bytes, imgMime, clipSeq)
            }
        } else dev.coval.app.ime.RemoteImeRouter.onRemoteClipboardImageReceived(peerId, bytes, imgMime, clipSeq)
    }

    private fun isClipHashAlreadySynced(hash: String): Boolean = synchronized(syncedClipHashes) {
        hash == lastSyncedClipHash || syncedClipHashes.contains(hash)
    }

    private fun markClipHashSynced(context: Context, hash: String, persist: Boolean) {
        synchronized(syncedClipHashes) {
            lastSyncedClipHash = hash; syncedClipHashes.remove(hash); syncedClipHashes.add(hash)
            while (syncedClipHashes.size > 64) syncedClipHashes.remove(syncedClipHashes.iterator().next())
        }
        if (persist) runCatching { context.getSharedPreferences(CLIP_PREF_NAME, Context.MODE_PRIVATE).edit().putString(KEY_LAST_SYNCED_HASH, hash).apply() }
    }

    private fun handleIncomingVfsList(reqEnv: JSONObject, replySender: (String) -> Unit) =
        ioExecutor.execute { runCatching { replySender(buildEnvelope("vfs_list_result", AndroidLocalVfsHandler.buildListPayload(reqEnv.optJSONObject("payload")), replyTo = reqEnv.optString("id"))) } }

    private fun handleIncomingVfsStat(reqEnv: JSONObject, replySender: (String) -> Unit) =
        ioExecutor.execute { runCatching { replySender(buildEnvelope("vfs_stat_result", AndroidLocalVfsHandler.buildStatPayload(reqEnv.optJSONObject("payload")), replyTo = reqEnv.optString("id"))) } }

    private fun handleIncomingVfsRead(reqEnv: JSONObject, replySender: (String) -> Unit) =
        ioExecutor.execute { runCatching { replySender(buildEnvelope("vfs_read_result", AndroidLocalVfsHandler.buildReadPayload(reqEnv.optJSONObject("payload")), replyTo = reqEnv.optString("id"))) } }

    private fun handleIncomingVfsMutate(reqEnv: JSONObject, replySender: (String) -> Unit) =
        ioExecutor.execute { runCatching { replySender(buildEnvelope("vfs_mutate_result", AndroidLocalVfsHandler.buildMutatePayload(reqEnv.optJSONObject("payload")), replyTo = reqEnv.optString("id"))) } }

    private fun parseVfsListResult(p: JSONObject?): RemoteVfsListPage {
        if (p == null) return RemoteVfsListPage(false, emptyList(), 0, false)
        val arr = p.optJSONArray("entries") ?: JSONArray()
        val list = (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let { o -> RemoteVfsEntry(o.optString("name"), o.optString("posixPath"), o.optBoolean("isDirectory"), o.optLong("sizeBytes"), o.optLong("modifiedMs")) } }
        return RemoteVfsListPage(p.optBoolean("ok", false), list, p.optInt("nextCursor", list.size), p.optBoolean("hasMore", false))
    }
    private fun parseVfsStatResult(p: JSONObject?): RemoteVfsStat =
        if (p == null) RemoteVfsStat(false, false, false, 0L, 0L)
        else RemoteVfsStat(p.optBoolean("ok", false), p.optBoolean("exists", false), p.optBoolean("isDirectory", false), p.optLong("sizeBytes", 0L), p.optLong("modifiedMs", 0L))
    private fun parseVfsReadResult(p: JSONObject?): RemoteVfsReadChunk {
        if (p == null) return RemoteVfsReadChunk(false, true, 0L, ByteArray(0), "空响应")
        val b64 = p.optString("dataB64", "")
        return RemoteVfsReadChunk(p.optBoolean("ok"), p.optBoolean("eof", true), p.optLong("totalSize"), if (b64.isEmpty()) ByteArray(0) else Base64.decode(b64, Base64.DEFAULT), p.optString("error").takeIf { it.isNotBlank() })
    }

    private fun recordDedupClipboard(contentHash: String, deviceName: String, text: String, imageBytes: ByteArray? = null) {
        val preview = text.replace('\r', ' ').replace('\n', ' ').trim().let { if (it.length > 140) it.take(140) + "..." else it }
        val nowWall = System.currentTimeMillis()
        val nowMono = SystemClock.elapsedRealtime()
        val time = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(nowWall))
        synchronized(clipItemsList) {
            clipItemsList.removeAll { it.deviceKey == contentHash || (nowMono - it.createdAtMonoMs) > 86_400_000L }
            clipItemsList.add(0, DeviceClipboardState(contentHash, deviceName, preview, text, time, nowWall, imageBytes, nowMono))
            while (clipItemsList.size > 50) clipItemsList.removeAt(clipItemsList.lastIndex)
            var imgBytes = 0L; for (i in clipItemsList.indices) { val b = clipItemsList[i].imageBytes ?: continue; if (imgBytes + b.size > 48L * 1024 * 1024) clipItemsList[i] = clipItemsList[i].copy(imageBytes = null) else imgBytes += b.size }
            _deviceClipboards.value = clipItemsList.toList()
        }
    }

    private fun sha256BytesHex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun isBlockedSensitive(text: String): Boolean =
        text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----")

    fun normalizeSafePosixPath(rawPath: String?): String {
        if (rawPath.isNullOrBlank() || rawPath == "/") return "/"
        val stack = ArrayDeque<String>()
        rawPath.replace('\\', '/').trim().split('/').forEach { if (it == "..") { if (stack.isNotEmpty()) stack.removeLast() } else if (it.isNotEmpty() && it != ".") stack.addLast(it) }
        return if (stack.isEmpty()) "/" else "/" + stack.joinToString("/")
    }
    private fun sha256Hex(text: String): String = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    private fun buildEnvelope(type: String, payload: JSONObject, explicitId: String? = null, replyTo: String? = null): String =
        JSONObject().apply { put("v", 5); put("id", explicitId ?: "syn-%08d".format(msgSeq.incrementAndGet())); if (!replyTo.isNullOrBlank()) put("replyTo", replyTo); put("monoMs", SystemClock.elapsedRealtime()); put("type", type); put("payload", payload) }.toString()
}
