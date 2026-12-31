package dev.coval.app.vfs

import android.content.Context
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.database.MatrixCursor
import android.graphics.Point
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.system.ErrnoException
import android.system.OsConstants
import android.webkit.MimeTypeMap
import dev.coval.app.R
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry
import dev.coval.app.service.RemoteVfsStat
import dev.coval.core.transport.CovalFsError
import java.io.FileNotFoundException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

internal fun requireExistingSafStat(posixPath: String, stat: RemoteVfsStat?): RemoteVfsStat {
    if (stat == null || !stat.ok || !stat.exists) {
        throw FileNotFoundException("Document not found: $posixPath")
    }
    return stat
}

/**
 * Native Android Storage Access Framework (SAF) DocumentsProvider.
 * Uses StorageManager.openProxyFileDescriptor backed by the zero-Base64 CVDT binary pool
 * across a 4-thread HandlerThread pool, guaranteeing full reads up to EOF and instant CANCEL on release.
 */
class CovalDocumentsProvider : DocumentsProvider() {
    companion object {
        private val DEFAULT_ROOT_PROJECTION = arrayOf(
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_FLAGS,
            Root.COLUMN_ICON,
            Root.COLUMN_TITLE,
            Root.COLUMN_SUMMARY,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_MIME_TYPES
        )
        private val DEFAULT_DOCUMENT_PROJECTION = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
            Document.COLUMN_SIZE
        )
        private val streamExecutor = Executors.newCachedThreadPool()
        private val proxyHandlers: Array<Handler> = Array(4) { idx ->
            val thread = HandlerThread("coval-saf-proxy-$idx").apply { start() }
            Handler(thread.looper)
        }
        private val nextHandlerIdx = AtomicInteger(0)
        private val activeHandleCounts = ConcurrentHashMap<String, Int>()

        private fun nextProxyHandler(): Handler =
            proxyHandlers[(nextHandlerIdx.getAndIncrement() and 0x7FFFFFFF) % proxyHandlers.size]
    }

    override fun onCreate(): Boolean {
        context?.let { AndroidSynergyHub.init(it) }
        return true
    }

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val ctx = context ?: return MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        val result = MatrixCursor(projection ?: DEFAULT_ROOT_PROJECTION)
        val onlineIds = AndroidSynergyHub.onlinePeerIds.value
        val trusted = AndroidTrustStore.loadAll(ctx)
        val onlinePeers = trusted.filter { onlineIds.contains(it.deviceId) }

        if (onlinePeers.isEmpty()) {
            result.newRow().apply {
                add(Root.COLUMN_ROOT_ID, "coval_empty")
                add(Root.COLUMN_FLAGS, 0)
                add(Root.COLUMN_ICON, R.drawable.ic_root_computer)
                add(Root.COLUMN_TITLE, "Coval")
                add(Root.COLUMN_SUMMARY, "暂无在线设备")
                add(Root.COLUMN_DOCUMENT_ID, "coval_empty:/")
                add(Root.COLUMN_MIME_TYPES, "*/*")
            }
            return result
        }

        onlinePeers.forEach { peer ->
            val iconRes = when (peer.platform.lowercase()) {
                "laptop" -> R.drawable.ic_root_laptop
                "windows" -> R.drawable.ic_root_computer
                "tablet" -> R.drawable.ic_root_tablet
                else -> if (peer.deviceName.contains("TB", ignoreCase = true)) R.drawable.ic_root_tablet else R.drawable.ic_root_phone
            }
            val summary = when (peer.platform.lowercase()) {
                "laptop" -> "Coval · 笔记本根目录"
                "windows" -> "Coval · 电脑根目录"
                "tablet" -> "Coval · 平板根目录"
                else -> "Coval · 手机根目录"
            }
            result.newRow().apply {
                add(Root.COLUMN_ROOT_ID, peer.deviceId)
                add(Root.COLUMN_FLAGS, Root.FLAG_SUPPORTS_CREATE or Root.FLAG_LOCAL_ONLY or Root.FLAG_SUPPORTS_IS_CHILD)
                add(Root.COLUMN_ICON, iconRes)
                add(Root.COLUMN_TITLE, peer.deviceName)
                add(Root.COLUMN_SUMMARY, summary)
                add(Root.COLUMN_DOCUMENT_ID, "${peer.deviceId}:/")
                add(Root.COLUMN_MIME_TYPES, "*/*")
            }
        }
        return result
    }

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val cols = if (projection.isNullOrEmpty()) DEFAULT_DOCUMENT_PROJECTION else projection
        val result = MatrixCursor(cols)
        val (peerId, posixPath) = parseDocId(documentId)
        if (posixPath == "/") {
            val rootName = context?.let { ctx ->
                AndroidTrustStore.loadAll(ctx).firstOrNull { it.deviceId == peerId }?.deviceName
            }.orEmpty().ifBlank { "Coval" }
            addDocumentRow(result, documentId, rootName, true, 0L, System.currentTimeMillis())
            return result
        }

        val displayName = posixPath.substringAfterLast('/').ifBlank { "file" }
        val cached = AndroidSynergyHub.getCachedVfsEntry(peerId, posixPath)
        if (cached != null) {
            addDocumentRow(result, documentId, cached.name.ifBlank { displayName }, cached.isDirectory, cached.sizeBytes, cached.modifiedMs)
            return result
        }

        val stat = requireExistingSafStat(posixPath, AndroidSynergyHub.requestRemoteVfsStatBlocking(peerId, posixPath))
        addDocumentRow(result, documentId, displayName, stat.isDirectory, stat.sizeBytes, stat.modifiedMs)
        return result
    }

    override fun queryChildDocuments(parentDocumentId: String, projection: Array<out String>?, sortOrder: String?): Cursor {
        val cols = if (projection.isNullOrEmpty()) DEFAULT_DOCUMENT_PROJECTION else projection
        val result = MatrixCursor(cols)
        val (peerId, posixPath) = parseDocId(parentDocumentId)
        if (peerId == "coval_empty") return result
        val entries: List<RemoteVfsEntry> = AndroidSynergyHub.requestRemoteVfsListBlocking(peerId, posixPath) ?: return result
        entries.forEach { entry ->
            val docId = "$peerId:${entry.posixPath}"
            addDocumentRow(result, docId, entry.name, entry.isDirectory, entry.sizeBytes, entry.modifiedMs)
        }
        return result
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val (pPeer, pPath) = parseDocId(parentDocumentId)
        val (cPeer, cPath) = parseDocId(documentId)
        if (pPeer != cPeer) return false
        if (pPath == "/") return true
        return cPath == pPath || cPath.startsWith("${pPath.trimEnd('/')}/")
    }

    override fun findDocumentPath(parentDocumentId: String?, childDocumentId: String): DocumentsContract.Path {
        val (cPeer, cPath) = parseDocId(childDocumentId)
        val startPath = parentDocumentId?.let { parseDocId(it).second } ?: "/"
        val pathIds = ArrayList<String>()
        val rootId = if (parentDocumentId == null) cPeer else null
        pathIds.add("$cPeer:$startPath")
        if (cPath != startPath) {
            val rel = if (startPath == "/") cPath.trimStart('/') else cPath.removePrefix(startPath.trimEnd('/')).trimStart('/')
            var acc = if (startPath == "/") "" else startPath.trimEnd('/')
            rel.split('/').filter { it.isNotEmpty() }.forEach { seg ->
                acc = "$acc/$seg"
                pathIds.add("$cPeer:$acc")
            }
        }
        return DocumentsContract.Path(rootId, pathIds)
    }

    override fun openDocumentThumbnail(documentId: String, sizeHint: Point?, signal: CancellationSignal?): AssetFileDescriptor {
        val (peerId, posixPath) = parseDocId(documentId)
        if (peerId == "coval_empty") throw FileNotFoundException("No active peer")
        return CovalSafThumbnailHelper.openThumbnail(context, peerId, posixPath, sizeHint, signal)
    }

    override fun openDocument(documentId: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        val (peerId, posixPath) = parseDocId(documentId)
        if (peerId == "coval_empty") throw FileNotFoundException("No active peer")

        val ctx = context
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && ctx != null) {
            val storageMgr = ctx.getSystemService(Context.STORAGE_SERVICE) as? StorageManager
            if (storageMgr != null) {
                val accessMode = ParcelFileDescriptor.parseMode(mode)
                val truncateOnOpen = (accessMode and ParcelFileDescriptor.MODE_TRUNCATE) != 0
                return storageMgr.openProxyFileDescriptor(
                    accessMode,
                    RemoteSeekableCallback(peerId, posixPath, truncateOnOpen),
                    nextProxyHandler()
                )
            }
        }
        return openPipeFallback(peerId, posixPath, mode, signal)
    }

    private fun openPipeFallback(peerId: String, posixPath: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        val pipe = ParcelFileDescriptor.createPipe()
        val readEnd = pipe[0]
        val writeEnd = pipe[1]
        if (mode.contains("w")) {
            streamExecutor.execute {
                ParcelFileDescriptor.AutoCloseInputStream(readEnd).use { input ->
                    val buf = ByteArray(AndroidSynergyHub.MAX_READ_CHUNK_BYTES)
                    val shouldTruncate = !mode.contains("a")
                    var offset = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) {
                            if (offset == 0L && shouldTruncate) AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "write_chunk", posixPath, offset = 0L, data = ByteArray(0), truncate = true)
                            break
                        }
                        val chunk = if (n == buf.size) buf else buf.copyOf(n)
                        if (!AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "write_chunk", posixPath, offset = offset, data = chunk, truncate = (offset == 0L && shouldTruncate))) break
                        offset += n
                    }
                }
            }
            return writeEnd
        }
        streamExecutor.execute {
            ParcelFileDescriptor.AutoCloseOutputStream(writeEnd).use { output ->
                var offset = 0L
                while (signal?.isCanceled != true) {
                    val chunk = AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, posixPath, offset, AndroidSynergyHub.MAX_READ_CHUNK_BYTES) ?: break
                    if (!chunk.ok) break
                    if (chunk.data.isNotEmpty()) { output.write(chunk.data); offset += chunk.data.size }
                    if (chunk.eof || chunk.data.isEmpty()) break
                }
                output.flush()
            }
        }
        return readEnd
    }

    override fun createDocument(parentDocumentId: String, mimeType: String, displayName: String): String {
        val (peerId, parentPath) = parseDocId(parentDocumentId)
        val childPath = if (parentPath == "/") "/$displayName" else "${parentPath.trimEnd('/')}/$displayName"
        val ok = if (mimeType == Document.MIME_TYPE_DIR) {
            AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "mkdir", childPath)
        } else {
            AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "write_chunk", childPath, offset = 0L, data = ByteArray(0), truncate = true)
        }
        if (!ok) throw FileNotFoundException("Failed to create $childPath")
        CvdtDataClientPool.invalidatePath(peerId, childPath)
        return "$peerId:$childPath"
    }

    override fun deleteDocument(documentId: String) {
        val (peerId, posixPath) = parseDocId(documentId)
        if (!AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "delete", posixPath)) {
            throw FileNotFoundException("Failed to delete $posixPath")
        }
        CvdtDataClientPool.invalidatePath(peerId, posixPath)
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val (peerId, posixPath) = parseDocId(documentId)
        val parent = posixPath.substringBeforeLast('/', "")
        val newPath = if (parent.isEmpty()) "/$displayName" else "$parent/$displayName"
        if (!AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "rename", posixPath, targetPath = newPath)) {
            throw FileNotFoundException("Failed to rename $posixPath")
        }
        CvdtDataClientPool.invalidatePath(peerId, posixPath)
        CvdtDataClientPool.invalidatePath(peerId, newPath)
        return "$peerId:$newPath"
    }

    private fun addDocumentRow(cursor: MatrixCursor, docId: String, displayName: String, isDirectory: Boolean, sizeBytes: Long, modifiedMs: Long) {
        val mime = if (isDirectory) Document.MIME_TYPE_DIR else guessMimeType(displayName)
        val baseFlags = if (isDirectory) {
            Document.FLAG_DIR_SUPPORTS_CREATE or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
        } else {
            Document.FLAG_SUPPORTS_WRITE or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
        }
        val flags = if (!isDirectory && mime.startsWith("image/")) baseFlags or Document.FLAG_SUPPORTS_THUMBNAIL else baseFlags
        cursor.newRow().apply {
            add(Document.COLUMN_DOCUMENT_ID, docId)
            add(Document.COLUMN_MIME_TYPE, mime)
            add(Document.COLUMN_DISPLAY_NAME, displayName)
            add(Document.COLUMN_LAST_MODIFIED, if (modifiedMs > 0L) modifiedMs else null)
            add(Document.COLUMN_FLAGS, flags)
            add(Document.COLUMN_SIZE, if (isDirectory) null else sizeBytes)
        }
    }

    private fun parseDocId(docId: String): Pair<String, String> {
        val idx = docId.indexOf(':')
        if (idx <= 0) return docId to "/"
        return docId.substring(0, idx) to AndroidSynergyHub.normalizeSafePosixPath(docId.substring(idx + 1))
    }

    private fun guessMimeType(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return if (ext.isEmpty()) "application/octet-stream"
        else MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    private class RemoteSeekableCallback(
        private val peerId: String,
        private val posixPath: String,
        truncateOnOpen: Boolean = false
    ) : ProxyFileDescriptorCallback() {
        private val handleKey = "$peerId:$posixPath"
        private var knownSize: Long = -1L
        private var knownMtimeMs: Long = 0L
        private var wasWritten: Boolean = false

        init {
            if (truncateOnOpen) {
                val truncatedOk = if (CvdtDataClientPool.hasEndpoint(peerId)) {
                    CvdtDataClientPool.truncateBlocking(peerId, posixPath, 0L) == 0
                } else {
                    AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "write_chunk", posixPath, offset = 0L, data = ByteArray(0), truncate = true)
                }
                if (!truncatedOk) {
                    throw ErrnoException("truncateOnOpen", OsConstants.EIO)
                }
                knownSize = 0L
                wasWritten = true
            }
            activeHandleCounts.compute(handleKey) { _, cur -> (cur ?: 0) + 1 }
        }

        override fun onGetSize(): Long {
            if (knownSize >= 0L) return knownSize
            val cached = AndroidSynergyHub.getCachedVfsEntry(peerId, posixPath)
            if (cached != null && !cached.isDirectory) {
                knownSize = cached.sizeBytes
                knownMtimeMs = cached.modifiedMs
                return knownSize
            }
            val stat = AndroidSynergyHub.requestRemoteVfsStatBlocking(peerId, posixPath)
                ?: throw ErrnoException("onGetSize", OsConstants.EIO)
            if (!stat.ok || !stat.exists) throw ErrnoException("onGetSize", OsConstants.ENOENT)
            knownSize = stat.sizeBytes
            knownMtimeMs = stat.modifiedMs
            return knownSize
        }

        override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
            if (size <= 0) return 0
            val fileSize = onGetSize()
            if (offset >= fileSize) return 0
            val targetTotal = minOf(size.toLong(), fileSize - offset).toInt()
            var copied = 0

            // Loop until the requested slice is completely filled or true EOF is reached;
            // Android's ProxyFileDescriptor treats any short read as premature EOF.
            while (copied < targetTotal) {
                val curOff = offset + copied
                val rem = targetTotal - copied
                if (CvdtDataClientPool.hasEndpoint(peerId)) {
                    val res = CvdtDataClientPool.readBlocking(peerId, posixPath, curOff, rem, fileSize, knownMtimeMs, priority = 0)
                    if (!res.ok) throw ErrnoException("onRead", mapErrno(res.error))
                    if (res.data.isEmpty()) break
                    val n = minOf(rem, res.data.size)
                    System.arraycopy(res.data, 0, data, copied, n)
                    copied += n
                    if (res.eof && curOff + n >= fileSize) break
                } else {
                    val chunk = AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, posixPath, curOff, rem)
                        ?: throw ErrnoException("onRead", OsConstants.EIO)
                    if (!chunk.ok) throw ErrnoException("onRead", OsConstants.EIO)
                    if (chunk.data.isEmpty()) break
                    val n = minOf(rem, chunk.data.size)
                    System.arraycopy(chunk.data, 0, data, copied, n)
                    copied += n
                    if (chunk.eof) break
                }
            }
            return copied
        }

        override fun onWrite(offset: Long, size: Int, data: ByteArray): Int {
            if (size <= 0) return 0
            val slice = if (size == data.size) data else data.copyOf(size)
            wasWritten = true
            if (CvdtDataClientPool.hasEndpoint(peerId)) {
                val err = CvdtDataClientPool.writeBlocking(peerId, posixPath, offset, slice)
                if (err != CovalFsError.OK) throw ErrnoException("onWrite", mapErrno(err))
            } else {
                val ok = AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "write_chunk", posixPath, offset = offset, data = slice)
                if (!ok) throw ErrnoException("onWrite", OsConstants.EIO)
            }
            val end = offset + size
            if (knownSize < end) knownSize = end
            return size
        }

        override fun onFsync() {
            if (wasWritten && CvdtDataClientPool.hasEndpoint(peerId)) {
                CvdtDataClientPool.flushCloseBlocking(peerId, posixPath)
                wasWritten = false
            }
        }

        override fun onRelease() {
            if (wasWritten && CvdtDataClientPool.hasEndpoint(peerId)) {
                CvdtDataClientPool.flushCloseBlocking(peerId, posixPath)
                wasWritten = false
            }
            var remaining = 0
            activeHandleCounts.compute(handleKey) { _, cur ->
                val next = (cur ?: 1) - 1
                remaining = next
                if (next <= 0) null else next
            }
            if (remaining <= 0) {
                CvdtDataClientPool.cancelActiveReads(peerId, posixPath)
            }
        }

        private fun mapErrno(err: Int): Int = when (err) {
            CovalFsError.ENOENT -> OsConstants.ENOENT
            CovalFsError.EACCES -> OsConstants.EACCES
            CovalFsError.ESTALE -> OsConstants.ESTALE
            CovalFsError.ENOSPC -> OsConstants.ENOSPC
            CovalFsError.EBUSY -> OsConstants.EBUSY
            CovalFsError.EEXIST -> OsConstants.EEXIST
            CovalFsError.EISDIR -> OsConstants.EISDIR
            CovalFsError.ENOTDIR -> OsConstants.ENOTDIR
            CovalFsError.ENOTEMPTY -> OsConstants.ENOTEMPTY
            CovalFsError.EINVAL -> OsConstants.EINVAL
            CovalFsError.ETIMEDOUT -> OsConstants.ETIMEDOUT
            else -> OsConstants.EIO
        }
    }
}
