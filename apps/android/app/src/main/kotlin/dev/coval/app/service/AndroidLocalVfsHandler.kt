package dev.coval.app.service

import android.os.Environment
import android.os.StatFs
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.util.Locale

internal object AndroidLocalVfsHandler {
    const val DEFAULT_LIST_PAGE_SIZE = 1024
    const val MAX_LIST_PAGE_SIZE = 4096

    fun resolveAndroidRootFile(safePath: String, allowReadOnlyAlias: Boolean = false): File? {
        if (allowReadOnlyAlias) {
            AndroidClipboardImageHelper.resolveCachedBlobFile(AndroidSynergyHub.getAppContext(), safePath)?.let { return it }
        }
        val extRoot = Environment.getExternalStorageDirectory()
        val target = if (safePath == "/") extRoot else File(extRoot, safePath.trimStart('/'))
        val canonRoot = runCatching { extRoot.canonicalPath }.getOrNull() ?: return null
        val canonTarget = runCatching { target.canonicalPath }.getOrNull() ?: return null
        return if (canonTarget == canonRoot || canonTarget.startsWith("$canonRoot/")) target else null
    }

    fun buildListPayload(reqPayload: JSONObject?): JSONObject {
        val safePath = AndroidSynergyHub.normalizeSafePosixPath(reqPayload?.optString("path", "/"))
        val cursor = (reqPayload?.optInt("cursor", 0) ?: 0).coerceAtLeast(0)
        val rawLimit = reqPayload?.optInt("limit", DEFAULT_LIST_PAGE_SIZE) ?: DEFAULT_LIST_PAGE_SIZE
        val limit = (if (rawLimit <= 0) DEFAULT_LIST_PAGE_SIZE else rawLimit).coerceIn(1, MAX_LIST_PAGE_SIZE)
        val target = resolveAndroidRootFile(safePath)
        val arr = JSONArray()
        var ok = true
        var errMsg: String? = null
        var nextCursor = cursor
        var hasMore = false

        if (target == null || !target.exists() || !target.isDirectory) {
            ok = false
            errMsg = "目录不存在或未授予所有文件访问权限"
        } else {
            val children = target.listFiles()?.toList() ?: emptyList()
            val sorted = children.sortedWith(compareBy<File>({ !it.isDirectory }, { it.name.lowercase(Locale.ROOT) }))
            val total = sorted.size
            val start = cursor.coerceAtMost(total)
            val end = (start + limit).coerceAtMost(total)
            val prefix = safePath.trimEnd('/')
            for (i in start until end) {
                val f = sorted[i]
                arr.put(JSONObject().apply {
                    put("name", f.name)
                    put("posixPath", if (prefix.isEmpty()) "/${f.name}" else "$prefix/${f.name}")
                    put("isDirectory", f.isDirectory)
                    put("sizeBytes", if (f.isFile) f.length() else 0L)
                    put("modifiedMs", f.lastModified())
                })
            }
            nextCursor = end
            hasMore = end < total
        }

        return JSONObject().apply {
            put("path", safePath)
            put("ok", ok)
            if (errMsg != null) put("error", errMsg) else put("error", JSONObject.NULL)
            put("entries", arr)
            put("nextCursor", nextCursor)
            put("hasMore", hasMore)
        }
    }

    fun buildStatPayload(reqPayload: JSONObject?): JSONObject {
        val safePath = AndroidSynergyHub.normalizeSafePosixPath(reqPayload?.optString("path", "/"))
        val target = resolveAndroidRootFile(safePath, allowReadOnlyAlias = true)
        return JSONObject().apply {
            put("path", safePath)
            if (target == null) {
                put("ok", false); put("exists", false); put("isDirectory", false)
                put("sizeBytes", 0L); put("modifiedMs", 0L); put("error", "无效路径")
            } else if (!target.exists()) {
                put("ok", true); put("exists", false); put("isDirectory", false)
                put("sizeBytes", 0L); put("modifiedMs", 0L)
            } else {
                put("ok", true); put("exists", true); put("isDirectory", target.isDirectory)
                put("sizeBytes", if (target.isFile) target.length() else 0L)
                put("modifiedMs", target.lastModified())
                if (safePath == "/") {
                    runCatching {
                        val sf = StatFs(target.path)
                        put("totalBytes", sf.totalBytes)
                        put("freeBytes", sf.availableBytes)
                    }
                }
            }
        }
    }

    fun buildReadPayload(reqPayload: JSONObject?): JSONObject {
        val safePath = AndroidSynergyHub.normalizeSafePosixPath(reqPayload?.optString("path", "/"))
        val offset = reqPayload?.optLong("offset", 0L) ?: 0L
        val length = (reqPayload?.optInt("length", AndroidSynergyHub.MAX_READ_CHUNK_BYTES)
            ?: AndroidSynergyHub.MAX_READ_CHUNK_BYTES).coerceIn(1, AndroidSynergyHub.MAX_READ_CHUNK_BYTES)
        val target = resolveAndroidRootFile(safePath, allowReadOnlyAlias = true)
        return JSONObject().apply {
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
    }

    fun buildMutatePayload(reqPayload: JSONObject?): JSONObject {
        val op = reqPayload?.optString("op", "").orEmpty()
        if (op == "batch_delete") return buildBatchDeletePayload(reqPayload)
        val safePath = AndroidSynergyHub.normalizeSafePosixPath(reqPayload?.optString("path", "/"))
        val target = resolveAndroidRootFile(safePath)
        var ok = false
        var errMsg: String? = null
        if (target == null) {
            errMsg = "无效路径"
        } else {
            runCatching {
                when (op) {
                    "mkdir" -> ok = target.mkdirs() || target.isDirectory
                    "delete" -> {
                        if (isProtectedSystemPath(safePath)) {
                            errMsg = "禁止删除根目录或系统受保护目录"
                        } else {
                            val extRoot = Environment.getExternalStorageDirectory()
                            ok = AndroidTrashHelper.moveToTrashWithinRoot(
                                context = AndroidSynergyHub.getAppContext(),
                                rootDir = extRoot,
                                target = target,
                            )
                            if (!ok) errMsg = "移入回收站失败"
                        }
                    }
                    "rename" -> {
                        val dstSafe = AndroidSynergyHub.normalizeSafePosixPath(reqPayload?.optString("targetPath", "/"))
                        if (isProtectedSystemPath(safePath) || isProtectedSystemPath(dstSafe)) {
                            errMsg = "禁止重命名根目录或系统受保护目录"
                        } else {
                            val dst = resolveAndroidRootFile(dstSafe)
                            ok = dst != null && target.renameTo(dst)
                        }
                    }
                    "write_chunk" -> {
                        val offset = reqPayload?.optLong("offset", 0L) ?: 0L
                        val dataB64 = reqPayload?.optString("dataB64", "").orEmpty()
                        // Pre-check Base64 length before allocating decoded buffer (4 MiB -> 5,592,408 chars + whitespace margin)
                        if (offset < 0L || dataB64.length > 5_800_000) {
                            errMsg = "无效写入偏移或写入块超出上限"
                        } else {
                            val data = if (dataB64.isEmpty()) ByteArray(0) else Base64.decode(dataB64, Base64.DEFAULT)
                            if (data.size > 4 * 1024 * 1024) {
                                errMsg = "无效写入偏移或写入块超出上限"
                            } else {
                                writeChunkToFile(target, offset, data, reqPayload?.optBoolean("truncate", false) == true)
                                ok = true
                            }
                        }
                    }
                    else -> errMsg = "不支持的操作"
                }
            }.onFailure { errMsg = it.message }
        }
        return JSONObject().apply {
            put("ok", ok)
            if (ok) {
                val trimmed = safePath.trimEnd('/').ifEmpty { "/" }
                val parentPosix = if (trimmed == "/") "/" else trimmed.substringBeforeLast('/', "").ifEmpty { "/" }
                put("changedParent", parentPosix)
            }
            if (errMsg != null) put("error", errMsg) else put("error", JSONObject.NULL)
        }
    }

    private fun isProtectedSystemPath(safePath: String): Boolean {
        val norm = safePath.trimEnd('/').ifEmpty { "/" }
        return norm == "/" ||
            norm.equals("/Android", ignoreCase = true) ||
            norm.equals("/Android/data", ignoreCase = true) ||
            norm.equals("/Android/obb", ignoreCase = true)
    }

    internal fun writeChunkToFile(target: File, offset: Long, data: ByteArray, truncate: Boolean) {
        target.parentFile?.mkdirs()
        RandomAccessFile(target, "rw").use { raf ->
            if (offset == 0L && truncate) raf.setLength(0L)
            raf.seek(offset)
            raf.write(data)
        }
    }

    internal fun deleteSafeWithinRoot(rootCanonicalPrefix: String, target: File): Boolean {
        val path = target.toPath()
        if (java.nio.file.Files.isSymbolicLink(path)) {
            return java.nio.file.Files.deleteIfExists(path)
        }
        val canon = target.canonicalPath
        if (!canon.startsWith(rootCanonicalPrefix)) return false
        if (target.isDirectory) {
            val children = target.listFiles() ?: emptyArray()
            for (child in children) {
                if (!deleteSafeWithinRoot(rootCanonicalPrefix, child)) return false
            }
        }
        return target.delete()
    }

    private fun buildBatchDeletePayload(reqPayload: JSONObject?): JSONObject {
        val paths = reqPayload?.optJSONArray("paths")
            ?: return JSONObject().apply {
                put("ok", false); put("deletedCount", 0); put("failedPaths", JSONArray()); put("error", "缺少 paths 参数")
            }
        if (paths.length() > 256) {
            return JSONObject().apply {
                put("ok", false); put("deletedCount", 0); put("failedPaths", JSONArray())
                put("error", "单次批量删除路径数超过上限 (256)")
            }
        }
        val extRoot = Environment.getExternalStorageDirectory()
        val appCtx = AndroidSynergyHub.getAppContext()
        val failed = JSONArray()
        var deletedCount = 0
        for (i in 0 until paths.length()) {
            val safePath = AndroidSynergyHub.normalizeSafePosixPath(paths.optString(i, "/"))
            val target = resolveAndroidRootFile(safePath)
            val ok = if (target == null || isProtectedSystemPath(safePath)) {
                false
            } else {
                runCatching { AndroidTrashHelper.moveToTrashWithinRoot(appCtx, extRoot, target) }.getOrDefault(false)
            }
            if (ok) deletedCount++ else failed.put(safePath)
        }
        return JSONObject().apply {
            put("ok", failed.length() == 0)
            put("deletedCount", deletedCount)
            put("failedPaths", failed)
            put("error", if (failed.length() == 0) JSONObject.NULL else "部分文件删除失败")
        }
    }
}
