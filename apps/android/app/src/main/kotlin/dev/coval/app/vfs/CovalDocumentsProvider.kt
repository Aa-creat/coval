package dev.coval.app.vfs

import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.webkit.MimeTypeMap
import dev.coval.app.R
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.AndroidSynergyHub
import dev.coval.app.service.RemoteVfsEntry
import java.io.FileNotFoundException
import java.util.concurrent.Executors

/**
 * Native Android Storage Access Framework (SAF) DocumentsProvider.
 * Mounts every online paired peer's full root directory directly into the Android system Files app,
 * enabling transparent browse, open, copy, cut, paste, create, rename, and delete without manual downloads.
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
            // Keep Coval visible in system Files sidebar even when peers are temporarily offline.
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
            val iconRes = when {
                peer.platform == "windows" -> R.drawable.ic_root_computer
                peer.platform == "tablet" || peer.deviceName.contains("TB", ignoreCase = true) -> R.drawable.ic_root_tablet
                else -> R.drawable.ic_root_phone
            }
            val summary = when {
                peer.platform == "windows" -> "Coval · 电脑根目录"
                peer.platform == "tablet" -> "Coval · 平板根目录"
                else -> "Coval · 手机根目录"
            }
            result.newRow().apply {
                add(Root.COLUMN_ROOT_ID, peer.deviceId)
                add(Root.COLUMN_FLAGS, Root.FLAG_SUPPORTS_CREATE or Root.FLAG_LOCAL_ONLY)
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
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        val (peerId, posixPath) = parseDocId(documentId)
        val displayName = if (posixPath == "/") {
            context?.let { ctx -> AndroidTrustStore.loadAll(ctx).firstOrNull { it.deviceId == peerId }?.deviceName } ?: "Coval"
        } else {
            posixPath.substringAfterLast('/')
        }
        val isDir = posixPath == "/" || !displayName.contains('.')
        addDocumentRow(result, documentId, displayName, isDir, 0L, System.currentTimeMillis())
        return result
    }

    override fun queryChildDocuments(parentDocumentId: String, projection: Array<out String>?, sortOrder: String?): Cursor {
        val result = MatrixCursor(projection ?: DEFAULT_DOCUMENT_PROJECTION)
        val (peerId, posixPath) = parseDocId(parentDocumentId)
        if (peerId == "coval_empty") return result
        val entries: List<RemoteVfsEntry> = AndroidSynergyHub.requestRemoteVfsListBlocking(peerId, posixPath) ?: return result
        entries.forEach { entry ->
            val docId = "$peerId:${entry.posixPath}"
            addDocumentRow(result, docId, entry.name, entry.isDirectory, entry.sizeBytes, entry.modifiedMs)
        }
        return result
    }

    override fun openDocument(documentId: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        val (peerId, posixPath) = parseDocId(documentId)
        if (peerId == "coval_empty") throw FileNotFoundException("No active peer")

        val pipe = ParcelFileDescriptor.createPipe()
        val readEnd = pipe[0]
        val writeEnd = pipe[1]

        if (mode.contains("w")) {
            streamExecutor.execute {
                ParcelFileDescriptor.AutoCloseInputStream(readEnd).use { input ->
                    val buf = ByteArray(AndroidSynergyHub.MAX_READ_CHUNK_BYTES)
                    var offset = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        val chunk = if (n == buf.size) buf else buf.copyOf(n)
                        if (!AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "write_chunk", posixPath, offset = offset, data = chunk)) {
                            break
                        }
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
                    val chunk = AndroidSynergyHub.requestRemoteVfsReadBlocking(peerId, posixPath, offset, AndroidSynergyHub.MAX_READ_CHUNK_BYTES)
                        ?: break
                    if (!chunk.ok) break
                    if (chunk.data.isNotEmpty()) {
                        output.write(chunk.data)
                        offset += chunk.data.size
                    }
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
            AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "write_chunk", childPath, offset = 0L, data = ByteArray(0))
        }
        if (!ok) throw FileNotFoundException("Failed to create $childPath")
        return "$peerId:$childPath"
    }

    override fun deleteDocument(documentId: String) {
        val (peerId, posixPath) = parseDocId(documentId)
        if (!AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "delete", posixPath)) {
            throw FileNotFoundException("Failed to delete $posixPath")
        }
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val (peerId, posixPath) = parseDocId(documentId)
        val parent = posixPath.substringBeforeLast('/', "")
        val newPath = if (parent.isEmpty()) "/$displayName" else "$parent/$displayName"
        if (!AndroidSynergyHub.requestRemoteVfsMutateBlocking(peerId, "rename", posixPath, targetPath = newPath)) {
            throw FileNotFoundException("Failed to rename $posixPath")
        }
        return "$peerId:$newPath"
    }

    private fun addDocumentRow(
        cursor: MatrixCursor,
        docId: String,
        displayName: String,
        isDirectory: Boolean,
        sizeBytes: Long,
        modifiedMs: Long
    ) {
        val mime = if (isDirectory) Document.MIME_TYPE_DIR else guessMimeType(displayName)
        val flags = if (isDirectory) {
            Document.FLAG_DIR_SUPPORTS_CREATE or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
        } else {
            Document.FLAG_SUPPORTS_WRITE or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
        }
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
}
