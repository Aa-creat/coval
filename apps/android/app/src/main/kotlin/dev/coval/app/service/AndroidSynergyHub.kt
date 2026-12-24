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

data class DeviceClipboardState(val deviceKey: String, val deviceName: String, val preview: String, val fullText: String, val timeText: String, val createdAtMs: Long = System.currentTimeMillis())
data class RemoteVfsEntry(val name: String, val posixPath: String, val isDirectory: Boolean, val sizeBytes: Long, val modifiedMs: Long = 0L)
data class RemoteVfsReadChunk(val ok: Boolean, val eof: Boolean, val totalSize: Long, val data: ByteArray, val error: String?)

object AndroidSynergyHub {
    const val DOCUMENTS_AUTHORITY = "dev.coval.app.documents"
    const val MAX_READ_CHUNK_BYTES = 192 * 1024
    private const val MAX_INLINE_CLIP_BYTES = 64 * 1024
    private const val VFS_TIMEOUT_MS = 8_000L

    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newCachedThreadPool()
    private val msgSeq = AtomicLong(1)
    private val activeSenders = ConcurrentHashMap<String, (String) -> Unit>()
    private val pendingVfsList = ConcurrentHashMap<String, CompletableFuture<Pair<Boolean, List<RemoteVfsEntry>>>>()
    private val pendingVfsRead = ConcurrentHashMap<String, CompletableFuture<RemoteVfsReadChunk>>()
    private val pendingVfsMutate = ConcurrentHashMap<String, CompletableFuture<Boolean>>()

    @Volatile private var appContext: Context? = null
    @Volatile private var clipListenerRegistered = false
    @Volatile private var lastClipHash: String = ""
    @Volatile private var lastClipMonoMs: Long = 0L

    private val clipItemsList = ArrayList<DeviceClipboardState>()
    private val _deviceClipboards = MutableStateFlow<List<DeviceClipboardState>>(emptyList())
    val deviceClipboards: StateFlow<List<DeviceClipboardState>> = _deviceClipboards.asStateFlow()

    private val _onlinePeerIds = MutableStateFlow<Set<String>>(emptySet())
    val onlinePeerIds: StateFlow<Set<String>> = _onlinePeerIds.asStateFlow()

    fun init(context: Context) {
        val ctx = context.applicationContext
        appContext = ctx
        dev.coval.app.security.AndroidDeviceInfo.init(ctx)
        if (!clipListenerRegistered) {
            clipListenerRegistered = true
            mainHandler.post {
                runCatching {
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@runCatching
                    cm.addPrimaryClipChangedListener { autoSyncSystemClipboard(ctx) }
                }
            }
        }
    }

    fun registerSender(peerId: String, sender: (String) -> Unit) {
        activeSenders[peerId] = sender
        _onlinePeerIds.value = activeSenders.keys.toSet()
        notifyDocumentsRootsChanged()
    }

    fun unregisterSender(peerId: String, sender: (String) -> Unit) {
        activeSenders.remove(peerId, sender)
        _onlinePeerIds.value = activeSenders.keys.toSet()
        notifyDocumentsRootsChanged()
    }

    fun refreshTrustedPeerMetadata(peerId: String, deviceName: String, platform: String, host: String, port: Int) {
        val ctx = appContext ?: return
        if (dev.coval.app.security.AndroidTrustStore.loadAll(ctx).any { it.deviceId == peerId }) {
            dev.coval.app.security.AndroidTrustStore.saveOrUpdate(
                ctx,
                dev.coval.app.security.TrustedPeer(peerId, deviceName, platform, host, port)
            )
            notifyDocumentsRootsChanged()
        }
    }

    private fun notifyDocumentsRootsChanged() {
        val ctx = appContext ?: return
        runCatching {
            ctx.contentResolver.notifyChange(DocumentsContract.buildRootsUri(DOCUMENTS_AUTHORITY), null)
        }
    }

    fun handleIncomingControl(
        peerId: String,
        peerName: String,
        env: JSONObject,
        replySender: (String) -> Unit
    ) {
        val replyTo = env.optString("replyTo", "")
        when (env.optString("type")) {
            "clipboard_push" -> handleIncomingClipboard(peerId, peerName, env.optJSONObject("payload") ?: return)
            "vfs_list" -> handleIncomingVfsList(env, replySender)
            "vfs_list_result" -> pendingVfsList.remove(replyTo)?.complete(parseVfsListResult(env.optJSONObject("payload")))
            "vfs_read" -> handleIncomingVfsRead(env, replySender)
            "vfs_read_result" -> pendingVfsRead.remove(replyTo)?.complete(parseVfsReadResult(env.optJSONObject("payload")))
            "vfs_mutate" -> handleIncomingVfsMutate(env, replySender)
            "vfs_mutate_result" -> pendingVfsMutate.remove(replyTo)?.complete(env.optJSONObject("payload")?.optBoolean("ok", false) == true)
        }
    }

    fun autoSyncSystemClipboard(context: Context) {
        if (activeSenders.isEmpty()) return
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = runCatching { cm.primaryClip }.getOrNull() ?: return
        val desc = clip.description
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            desc?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
        ) return
        if (clip.itemCount == 0) return
        val text = runCatching { clip.getItemAt(0).coerceToText(context)?.toString() }.getOrNull().orEmpty()
        if (text.isBlank() || isBlockedSensitive(text) || text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return

        val normalized = text.replace("\r\n", "\n")
        val hash = sha256Hex(normalized)
        val now = SystemClock.elapsedRealtime()
        if (hash == lastClipHash && now - lastClipMonoMs < 15_000L) return
        lastClipHash = hash
        lastClipMonoMs = now
        recordDedupClipboard(hash, dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context), text)
        broadcastClipboardInternal(text, hash)
    }

    fun sendCurrentSystemClipboard(context: Context): String {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return "无法访问系统剪贴板"
        val clip = cm.primaryClip ?: return "当前剪贴板为空"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            clip.description?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
        ) return "已拦截敏感密码类剪贴板内容"
        if (clip.itemCount == 0) return "当前剪贴板为空"
        val text = clip.getItemAt(0).coerceToText(context)?.toString().orEmpty()
        if (text.isBlank()) return "内容为空，未发送"
        if (isBlockedSensitive(text)) return "已拦截私钥/敏感内容"
        if (text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return "文本超过 64 KB 上限"
        if (activeSenders.isEmpty()) return "当前无在线设备"
        val hash = sha256Hex(text.replace("\r\n", "\n"))
        lastClipHash = hash
        lastClipMonoMs = SystemClock.elapsedRealtime()
        recordDedupClipboard(hash, dev.coval.app.security.AndroidDeviceInfo.getDeviceName(context), text)
        val count = broadcastClipboardInternal(text, hash)
        return "已同步至 $count 台在线设备"
    }

    private fun broadcastClipboardInternal(text: String, hash: String): Int {
        val payload = JSONObject().apply {
            put("text", text)
            put("sha256", hash)
            put("sourceDeviceName", dev.coval.app.security.AndroidDeviceInfo.getDeviceName())
            put("isSensitive", false)
        }
        val frame = buildEnvelope("clipboard_push", payload)
        val targets = activeSenders.values.toList()
        ioExecutor.execute { targets.forEach { send -> runCatching { send(frame) } } }
        return targets.size
    }

    fun requestRemoteVfsListBlocking(peerId: String, rawPath: String): List<RemoteVfsEntry>? {
        val sender = activeSenders[peerId] ?: return null
        val safePath = normalizeSafePosixPath(rawPath)
        val reqId = "vl-${msgSeq.incrementAndGet()}"
        val future = CompletableFuture<Pair<Boolean, List<RemoteVfsEntry>>>()
        pendingVfsList[reqId] = future
        val frame = buildEnvelope("vfs_list", JSONObject().put("path", safePath), explicitId = reqId)
        return try {
            sender(frame)
            val res = future.get(VFS_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            if (res.first) res.second else null
        } catch (_: Exception) {
            null
        } finally {
            pendingVfsList.remove(reqId)
        }
    }

    fun requestRemoteVfsReadBlocking(peerId: String, rawPath: String, offset: Long, length: Int): RemoteVfsReadChunk? {
        val sender = activeSenders[peerId] ?: return null
        val safePath = normalizeSafePosixPath(rawPath)
        val reqId = "vr-${msgSeq.incrementAndGet()}"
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

    fun requestRemoteVfsMutateBlocking(
        peerId: String,
        op: String,
        rawPath: String,
        targetPath: String? = null,
        offset: Long = 0L,
        data: ByteArray? = null
    ): Boolean {
        val sender = activeSenders[peerId] ?: return false
        val reqId = "vm-${msgSeq.incrementAndGet()}"
        val future = CompletableFuture<Boolean>()
        pendingVfsMutate[reqId] = future
        val payload = JSONObject().apply {
            put("op", op)
            put("path", normalizeSafePosixPath(rawPath))
            if (targetPath != null) put("targetPath", normalizeSafePosixPath(targetPath))
            if (offset > 0L) put("offset", offset)
            if (data != null) put("dataB64", Base64.encodeToString(data, Base64.NO_WRAP))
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

    private fun handleIncomingClipboard(peerId: String, peerName: String, payload: JSONObject) {
        val text = payload.optString("text", "")
        if (payload.optBoolean("isSensitive", false) || text.isEmpty() || isBlockedSensitive(text)) return
        if (text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return
        val source = payload.optString("sourceDeviceName").ifBlank { peerName }
        val hash = sha256Hex(text.replace("\r\n", "\n"))
        recordDedupClipboard(hash, source, text)
        val now = SystemClock.elapsedRealtime()
        if (hash == lastClipHash && now - lastClipMonoMs < 15_000L) return
        lastClipHash = hash
        lastClipMonoMs = now
        val ctx = appContext ?: return
        mainHandler.post {
            runCatching {
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("Coval", text))
            }
        }
    }

    private fun resolveAndroidRootFile(safePath: String): File? {
        val extRoot = Environment.getExternalStorageDirectory()
        val target = if (safePath == "/") extRoot else File(extRoot, safePath.trimStart('/'))
        val canonRoot = runCatching { extRoot.canonicalPath }.getOrNull() ?: return null
        val canonTarget = runCatching { target.canonicalPath }.getOrNull() ?: return null
        return if (canonTarget == canonRoot || canonTarget.startsWith("$canonRoot/")) target else null
    }

    private fun handleIncomingVfsList(reqEnv: JSONObject, replySender: (String) -> Unit) {
        val safePath = normalizeSafePosixPath(reqEnv.optJSONObject("payload")?.optString("path", "/"))
        val target = resolveAndroidRootFile(safePath)
        val arr = JSONArray()
        var ok = true
        var errMsg: String? = null
        if (target == null || !target.exists() || !target.isDirectory) {
            ok = false
            errMsg = "目录不存在或未授予所有文件访问权限"
        } else {
            val children = target.listFiles()?.filter { !it.name.startsWith(".") } ?: emptyList()
            val sorted = children.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) })).take(4096)
            val prefix = safePath.trimEnd('/')
            sorted.forEach { f ->
                arr.put(JSONObject().apply {
                    put("name", f.name)
                    put("posixPath", if (prefix.isEmpty()) "/${f.name}" else "$prefix/${f.name}")
                    put("isDirectory", f.isDirectory)
                    put("sizeBytes", if (f.isFile) f.length() else 0L)
                    put("modifiedMs", f.lastModified())
                })
            }
        }
        val payload = JSONObject().apply {
            put("path", safePath)
            put("ok", ok)
            if (errMsg != null) put("error", errMsg) else put("error", JSONObject.NULL)
            put("entries", arr)
        }
        val frame = buildEnvelope("vfs_list_result", payload, replyTo = reqEnv.optString("id"))
        ioExecutor.execute { runCatching { replySender(frame) } }
    }

    private fun handleIncomingVfsRead(reqEnv: JSONObject, replySender: (String) -> Unit) {
        val p = reqEnv.optJSONObject("payload")
        val safePath = normalizeSafePosixPath(p?.optString("path", "/"))
        val offset = p?.optLong("offset", 0L) ?: 0L
        val length = (p?.optInt("length", MAX_READ_CHUNK_BYTES) ?: MAX_READ_CHUNK_BYTES).coerceIn(1, MAX_READ_CHUNK_BYTES)
        val target = resolveAndroidRootFile(safePath)
        val payload = JSONObject().apply {
            put("path", safePath)
            put("offset", offset)
            if (target == null || !target.isFile) {
                put("ok", false); put("eof", true); put("totalSize", 0L); put("error", "文件不存在")
            } else {
                runCatching {
                    RandomAccessFile(target, "r").use { raf ->
                        val total = raf.length()
                        if (offset < 0L || offset >= total) {
                            put("ok", true); put("eof", true); put("totalSize", total); put("dataB64", "")
                        } else {
                            raf.seek(offset)
                            val toRead = minOf(length.toLong(), total - offset).toInt()
                            val buf = ByteArray(toRead)
                            val read = raf.read(buf)
                            val actual = if (read <= 0) ByteArray(0) else if (read == toRead) buf else buf.copyOf(read)
                            put("ok", true)
                            put("eof", offset + actual.size >= total)
                            put("totalSize", total)
                            put("dataB64", Base64.encodeToString(actual, Base64.NO_WRAP))
                        }
                    }
                }.onFailure { ex ->
                    put("ok", false); put("eof", true); put("totalSize", 0L); put("error", ex.message ?: "读取失败")
                }
            }
        }
        val frame = buildEnvelope("vfs_read_result", payload, replyTo = reqEnv.optString("id"))
        ioExecutor.execute { runCatching { replySender(frame) } }
    }

    private fun handleIncomingVfsMutate(reqEnv: JSONObject, replySender: (String) -> Unit) {
        val p = reqEnv.optJSONObject("payload")
        val op = p?.optString("op", "").orEmpty()
        val target = resolveAndroidRootFile(normalizeSafePosixPath(p?.optString("path", "/")))
        var ok = false
        var errMsg: String? = null
        if (target == null) {
            errMsg = "无效路径"
        } else {
            runCatching {
                when (op) {
                    "mkdir" -> ok = target.mkdirs() || target.isDirectory
                    "delete" -> ok = if (target.isDirectory) target.deleteRecursively() else target.delete()
                    "rename" -> {
                        val dst = resolveAndroidRootFile(normalizeSafePosixPath(p?.optString("targetPath", "/")))
                        ok = dst != null && target.renameTo(dst)
                    }
                    "write_chunk" -> {
                        target.parentFile?.mkdirs()
                        val offset = p?.optLong("offset", 0L) ?: 0L
                        val data = p?.optString("dataB64", "").orEmpty().let { if (it.isEmpty()) ByteArray(0) else Base64.decode(it, Base64.DEFAULT) }
                        RandomAccessFile(target, "rw").use { raf ->
                            if (offset == 0L) raf.setLength(0L)
                            raf.seek(offset)
                            raf.write(data)
                        }
                        ok = true
                    }
                    else -> errMsg = "不支持的操作"
                }
            }.onFailure { errMsg = it.message }
        }
        val payload = JSONObject().apply {
            put("ok", ok)
            if (errMsg != null) put("error", errMsg) else put("error", JSONObject.NULL)
        }
        val frame = buildEnvelope("vfs_mutate_result", payload, replyTo = reqEnv.optString("id"))
        ioExecutor.execute { runCatching { replySender(frame) } }
    }

    private fun parseVfsListResult(payload: JSONObject?): Pair<Boolean, List<RemoteVfsEntry>> {
        if (payload == null) return false to emptyList()
        val ok = payload.optBoolean("ok", false)
        val arr = payload.optJSONArray("entries") ?: JSONArray()
        val list = buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(RemoteVfsEntry(obj.optString("name"), obj.optString("posixPath"), obj.optBoolean("isDirectory"), obj.optLong("sizeBytes"), obj.optLong("modifiedMs")))
            }
        }
        return ok to list
    }

    private fun parseVfsReadResult(payload: JSONObject?): RemoteVfsReadChunk {
        if (payload == null) return RemoteVfsReadChunk(false, true, 0L, ByteArray(0), "空响应")
        val b64 = payload.optString("dataB64", "")
        val data = if (b64.isEmpty()) ByteArray(0) else Base64.decode(b64, Base64.DEFAULT)
        return RemoteVfsReadChunk(payload.optBoolean("ok"), payload.optBoolean("eof", true), payload.optLong("totalSize"), data, payload.optString("error").takeIf { it.isNotBlank() })
    }

    private fun recordDedupClipboard(contentHash: String, deviceName: String, text: String) {
        val preview = text.replace('\r', ' ').replace('\n', ' ').trim().let { if (it.length > 140) it.take(140) + "..." else it }
        val nowWall = System.currentTimeMillis()
        val cutoff = nowWall - 86_400_000L
        val time = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(nowWall))
        synchronized(clipItemsList) {
            clipItemsList.removeAll { it.deviceKey == contentHash || it.createdAtMs < cutoff }
            clipItemsList.add(0, DeviceClipboardState(contentHash, deviceName, preview, text, time, nowWall))
            _deviceClipboards.value = clipItemsList.toList()
        }
    }

    private fun isBlockedSensitive(text: String): Boolean =
        text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----")

    fun normalizeSafePosixPath(rawPath: String?): String {
        if (rawPath.isNullOrBlank() || rawPath == "/") return "/"
        val stack = ArrayDeque<String>()
        rawPath.replace('\\', '/').trim().split('/').forEach { part ->
            when {
                part.isEmpty() || part == "." -> Unit
                part == ".." -> if (stack.isNotEmpty()) stack.removeLast()
                else -> stack.addLast(part)
            }
        }
        return if (stack.isEmpty()) "/" else "/" + stack.joinToString("/")
    }

    private fun sha256Hex(text: String): String =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

    private fun buildEnvelope(type: String, payload: JSONObject, explicitId: String? = null, replyTo: String? = null): String =
        JSONObject().apply {
            put("v", 5)
            put("id", explicitId ?: "syn-%08d".format(msgSeq.incrementAndGet()))
            if (!replyTo.isNullOrBlank()) put("replyTo", replyTo)
            put("monoMs", SystemClock.elapsedRealtime())
            put("type", type)
            put("payload", payload)
        }.toString()
}
