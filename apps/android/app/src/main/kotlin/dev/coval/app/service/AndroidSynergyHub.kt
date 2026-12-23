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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

data class ClipHistoryRecord(
    val sourceName: String,
    val preview: String,
    val fullText: String,
    val timeText: String
)

data class RemoteVfsEntry(
    val name: String,
    val posixPath: String,
    val isDirectory: Boolean,
    val sizeBytes: Long
)

data class RemoteVfsViewState(
    val peerId: String? = null,
    val peerName: String? = null,
    val currentPath: String = "/",
    val statusText: String = "点击下方在线设备即可浏览其共享目录",
    val entries: List<RemoteVfsEntry> = emptyList()
)

object AndroidSynergyHub {
    private const val MAX_INLINE_CLIP_BYTES = 64 * 1024
    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newCachedThreadPool()
    private val msgSeq = AtomicLong(1)
    private val activeSenders = ConcurrentHashMap<String, (String) -> Unit>()

    @Volatile private var appContext: Context? = null
    @Volatile private var lastClipHash: String = ""
    @Volatile private var lastClipMonoMs: Long = 0L

    private val _clipHistory = MutableStateFlow<List<ClipHistoryRecord>>(emptyList())
    val clipHistory: StateFlow<List<ClipHistoryRecord>> = _clipHistory.asStateFlow()

    private val _vfsState = MutableStateFlow(RemoteVfsViewState())
    val vfsState: StateFlow<RemoteVfsViewState> = _vfsState.asStateFlow()

    private val _onlinePeerIds = MutableStateFlow<Set<String>>(emptySet())
    val onlinePeerIds: StateFlow<Set<String>> = _onlinePeerIds.asStateFlow()

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    fun registerSender(peerId: String, sender: (String) -> Unit) {
        activeSenders[peerId] = sender
        _onlinePeerIds.value = activeSenders.keys.toSet()
    }

    fun unregisterSender(peerId: String, sender: (String) -> Unit) {
        activeSenders.remove(peerId, sender)
        _onlinePeerIds.value = activeSenders.keys.toSet()
    }

    fun handleIncomingControl(
        peerId: String,
        peerName: String,
        env: JSONObject,
        replySender: (String) -> Unit
    ) {
        when (env.optString("type")) {
            "clipboard_push" -> handleIncomingClipboard(peerName, env.optJSONObject("payload") ?: return)
            "vfs_list" -> handleIncomingVfsList(env, replySender)
            "vfs_list_result" -> handleIncomingVfsListResult(peerId, peerName, env.optJSONObject("payload") ?: return)
        }
    }

    fun sendCurrentSystemClipboard(context: Context): String {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return "无法访问系统剪贴板"
        val clip = cm.primaryClip ?: return "当前剪贴板为空"
        val desc = clip.description
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            desc?.extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false) == true
        ) {
            return "已拦截敏感密码类剪贴板内容"
        }
        if (clip.itemCount == 0) return "当前剪贴板为空"
        val text = clip.getItemAt(0).coerceToText(context)?.toString().orEmpty()
        return broadcastClipboardText(text)
    }

    fun broadcastClipboardText(text: String): String {
        if (text.isBlank()) return "内容为空，未发送"
        if (isBlockedSensitive(text)) return "已拦截私钥/敏感内容"
        if (text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return "文本超过 64 KB 上限"
        if (activeSenders.isEmpty()) return "当前无在线设备"

        val hash = sha256Hex(text)
        lastClipHash = hash
        lastClipMonoMs = SystemClock.elapsedRealtime()
        recordHistory(Build.MODEL ?: "本机", text)

        val payload = JSONObject().apply {
            put("text", text)
            put("sha256", hash)
            put("sourceDeviceName", Build.MODEL ?: "Android")
            put("isSensitive", false)
        }
        val frame = buildEnvelope("clipboard_push", payload)
        val targets = activeSenders.values.toList()
        ioExecutor.execute {
            targets.forEach { send -> runCatching { send(frame) } }
        }
        return "已发送至 ${targets.size} 台在线设备"
    }

    fun browseRemoteVfs(peerId: String, peerName: String, rawPath: String) {
        val safePath = normalizeSafePosixPath(rawPath)
        val sender = activeSenders[peerId]
        if (sender == null) {
            _vfsState.value = RemoteVfsViewState(peerId, peerName, safePath, "「$peerName」当前未在线", emptyList())
            return
        }
        _vfsState.value = RemoteVfsViewState(peerId, peerName, safePath, "正在加载 $safePath ...", emptyList())
        val frame = buildEnvelope("vfs_list", JSONObject().put("path", safePath))
        ioExecutor.execute {
            runCatching { sender(frame) }.onFailure {
                _vfsState.value = RemoteVfsViewState(peerId, peerName, safePath, "请求目录失败", emptyList())
            }
        }
    }

    fun browseLocalSharedFolder(rawPath: String) {
        val safePath = normalizeSafePosixPath(rawPath)
        val result = listLocalSharedDirectory(safePath)
        _vfsState.value = RemoteVfsViewState(
            peerId = "__local__",
            peerName = "本机目录",
            currentPath = result.first,
            statusText = "${result.first}（共 ${result.second.size} 项）",
            entries = result.second
        )
    }

    private fun handleIncomingClipboard(peerName: String, payload: JSONObject) {
        val text = payload.optString("text", "")
        val sensitive = payload.optBoolean("isSensitive", false)
        if (sensitive || text.isEmpty() || isBlockedSensitive(text)) return
        if (text.toByteArray(Charsets.UTF_8).size > MAX_INLINE_CLIP_BYTES) return

        val hash = sha256Hex(text)
        val now = SystemClock.elapsedRealtime()
        if (hash == lastClipHash && now - lastClipMonoMs < 5_000L) return
        lastClipHash = hash
        lastClipMonoMs = now

        val source = payload.optString("sourceDeviceName").ifBlank { peerName }
        recordHistory(source, text)

        val ctx = appContext ?: return
        mainHandler.post {
            runCatching {
                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText("Coval", text))
            }
        }
    }

    private fun handleIncomingVfsList(reqEnv: JSONObject, replySender: (String) -> Unit) {
        val reqPath = reqEnv.optJSONObject("payload")?.optString("path", "/") ?: "/"
        val safePath = normalizeSafePosixPath(reqPath)
        val (resolvedPath, entries, errMsg) = listLocalSharedDirectoryTriple(safePath)
        val arr = JSONArray()
        entries.forEach { e ->
            arr.put(JSONObject().apply {
                put("name", e.name)
                put("posixPath", e.posixPath)
                put("isDirectory", e.isDirectory)
                put("sizeBytes", e.sizeBytes)
                put("modifiedMs", System.currentTimeMillis())
            })
        }
        val payload = JSONObject().apply {
            put("path", resolvedPath)
            put("ok", errMsg == null)
            if (errMsg != null) put("error", errMsg) else put("error", JSONObject.NULL)
            put("entries", arr)
        }
        val frame = buildEnvelope("vfs_list_result", payload, replyTo = reqEnv.optString("id"))
        ioExecutor.execute { runCatching { replySender(frame) } }
    }

    private fun handleIncomingVfsListResult(peerId: String, peerName: String, payload: JSONObject) {
        val path = payload.optString("path", "/")
        val ok = payload.optBoolean("ok", false)
        val err = payload.optString("error", "")
        val arr = payload.optJSONArray("entries") ?: JSONArray()
        val list = buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    RemoteVfsEntry(
                        name = obj.optString("name"),
                        posixPath = obj.optString("posixPath"),
                        isDirectory = obj.optBoolean("isDirectory", false),
                        sizeBytes = obj.optLong("sizeBytes", 0L)
                    )
                )
            }
        }
        _vfsState.value = RemoteVfsViewState(
            peerId = peerId,
            peerName = peerName,
            currentPath = path,
            statusText = if (ok) "$path（共 ${list.size} 项）" else "读取失败：$err",
            entries = list
        )
    }

    private fun listLocalSharedDirectory(safePath: String): Pair<String, List<RemoteVfsEntry>> {
        val t = listLocalSharedDirectoryTriple(safePath)
        return t.first to t.second
    }

    private fun listLocalSharedDirectoryTriple(safePath: String): Triple<String, List<RemoteVfsEntry>, String?> {
        val roots = linkedMapOf<String, File>()
        val extRoot = Environment.getExternalStorageDirectory()
        listOf("Download", "Pictures", "Documents", "DCIM", "Music").forEach { name ->
            val dir = File(extRoot, name)
            if (dir.exists() && dir.isDirectory) roots[name] = dir
        }
        appContext?.getExternalFilesDir(null)?.let { appDir ->
            if (appDir.exists()) roots["CovalFiles"] = appDir
        }

        if (safePath == "/") {
            val top = roots.keys.map { alias ->
                RemoteVfsEntry(alias, "/$alias", true, 0L)
            }
            return Triple("/", top, null)
        }

        val segments = safePath.trimStart('/').split('/').filter { it.isNotEmpty() }
        val baseDir = segments.firstOrNull()?.let { roots[it] }
            ?: return Triple(safePath, emptyList(), "目录不存在")

        var target = baseDir
        for (i in 1 until segments.size) {
            target = File(target, segments[i])
        }
        val canonicalBase = runCatching { baseDir.canonicalPath }.getOrNull()
        val canonicalTarget = runCatching { target.canonicalPath }.getOrNull()
        if (canonicalBase == null || canonicalTarget == null || !canonicalTarget.startsWith(canonicalBase) || !target.isDirectory) {
            return Triple(safePath, emptyList(), "路径无效或无权限")
        }

        val children = target.listFiles()?.filter { !it.isHidden } ?: emptyList()
        val sorted = children.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) })).take(64)
        val prefix = safePath.trimEnd('/')
        val entries = sorted.map { f ->
            RemoteVfsEntry(
                name = f.name,
                posixPath = "$prefix/${f.name}",
                isDirectory = f.isDirectory,
                sizeBytes = if (f.isFile) f.length() else 0L
            )
        }
        return Triple(safePath, entries, null)
    }

    private fun recordHistory(sourceName: String, text: String) {
        val preview = text.replace('\r', ' ').replace('\n', ' ').trim().let {
            if (it.length > 100) it.take(100) + "..." else it
        }
        val time = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
        val updated = (listOf(ClipHistoryRecord(sourceName, preview, text, time)) + _clipHistory.value).take(20)
        _clipHistory.value = updated
    }

    private fun isBlockedSensitive(text: String): Boolean =
        text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----")

    fun normalizeSafePosixPath(rawPath: String?): String {
        if (rawPath.isNullOrBlank() || rawPath == "/") return "/"
        val cleaned = rawPath.replace('\\', '/').trim()
        val stack = ArrayDeque<String>()
        cleaned.split('/').forEach { part ->
            when {
                part.isEmpty() || part == "." -> Unit
                part == ".." -> if (stack.isNotEmpty()) stack.removeLast()
                else -> stack.addLast(part)
            }
        }
        return if (stack.isEmpty()) "/" else "/" + stack.joinToString("/")
    }

    private fun sha256Hex(text: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun buildEnvelope(type: String, payload: JSONObject, replyTo: String? = null): String =
        JSONObject().apply {
            put("v", 5)
            put("id", "syn-%08d".format(msgSeq.incrementAndGet()))
            if (!replyTo.isNullOrBlank()) put("replyTo", replyTo)
            put("monoMs", SystemClock.elapsedRealtime())
            put("type", type)
            put("payload", payload)
        }.toString()
}
