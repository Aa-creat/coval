package dev.coval.app.vfs

import java.io.FileNotFoundException
import java.util.Locale

/**
 * Pure SAF document ID, path normalization, hierarchy, and filename validation helpers
 * extracted from [CovalDocumentsProvider] for deterministic JVM unit testing.
 */
internal object CovalSafPathHelper {
    fun normalizePosixPath(rawPath: String?): String {
        if (rawPath.isNullOrBlank() || rawPath == "/") return "/"
        val stack = ArrayDeque<String>()
        rawPath.replace("\u0000", "").replace('\\', '/').trim().split('/').forEach { rawSegment ->
            val segment = rawSegment.trim()
            when {
                segment == ".." -> if (stack.isNotEmpty()) stack.removeLast()
                segment.isNotEmpty() && segment != "." -> stack.addLast(segment)
            }
        }
        return if (stack.isEmpty()) "/" else "/" + stack.joinToString("/")
    }

    fun parseDocId(
        docId: String,
        normalizer: (String) -> String = ::normalizePosixPath
    ): Pair<String, String> {
        val idx = docId.indexOf(':')
        if (idx <= 0) return docId to "/"
        return docId.substring(0, idx) to normalizer(docId.substring(idx + 1))
    }

    fun isChildDocument(
        parentDocumentId: String,
        documentId: String,
        normalizer: (String) -> String = ::normalizePosixPath
    ): Boolean {
        val (pPeer, pPath) = parseDocId(parentDocumentId, normalizer)
        val (cPeer, cPath) = parseDocId(documentId, normalizer)
        if (pPeer != cPeer) return false
        if (pPath == "/") return true
        return cPath == pPath || cPath.startsWith("${pPath.trimEnd('/')}/")
    }

    fun buildDocumentPath(
        parentDocumentId: String?,
        childDocumentId: String,
        normalizer: (String) -> String = ::normalizePosixPath
    ): Pair<String?, List<String>> {
        val (cPeer, cPath) = parseDocId(childDocumentId, normalizer)
        val startPath = if (parentDocumentId != null) {
            if (!isChildDocument(parentDocumentId, childDocumentId, normalizer)) {
                throw FileNotFoundException("Document $childDocumentId is not under $parentDocumentId")
            }
            parseDocId(parentDocumentId, normalizer).second
        } else {
            "/"
        }
        val pathIds = ArrayList<String>()
        val rootId = if (parentDocumentId == null) cPeer else null
        pathIds.add("$cPeer:$startPath")
        if (cPath != startPath) {
            val rel = if (startPath == "/") {
                cPath.trimStart('/')
            } else {
                cPath.removePrefix(startPath.trimEnd('/')).trimStart('/')
            }
            var acc = if (startPath == "/") "" else startPath.trimEnd('/')
            rel.split('/').filter { it.isNotEmpty() }.forEach { seg ->
                acc = "$acc/$seg"
                pathIds.add("$cPeer:$acc")
            }
        }
        return rootId to pathIds
    }

    fun validateDisplayName(displayName: String): String {
        if (displayName.isBlank() || displayName == "." || displayName == "..") {
            throw IllegalArgumentException("Invalid display name: '$displayName'")
        }
        if (displayName.indexOf('/') >= 0 || displayName.indexOf('\\') >= 0 || displayName.indexOf('\u0000') >= 0) {
            throw IllegalArgumentException("Display name contains illegal path characters")
        }
        return displayName
    }

    fun resolveChildPath(parentPath: String, displayName: String): String {
        val safeName = validateDisplayName(displayName)
        val normalizedParent = normalizePosixPath(parentPath)
        return if (normalizedParent == "/") "/$safeName" else "$normalizedParent/$safeName"
    }

    fun resolveRenamePath(posixPath: String, displayName: String): String {
        val normalized = normalizePosixPath(posixPath)
        if (normalized == "/") {
            throw IllegalArgumentException("Cannot rename root directory")
        }
        val safeName = validateDisplayName(displayName)
        val parent = normalized.substringBeforeLast('/', "")
        return if (parent.isEmpty()) "/$safeName" else "$parent/$safeName"
    }

    fun extractLowercaseExtension(name: String): String {
        val lastDot = name.lastIndexOf('.')
        if (lastDot <= 0 || lastDot == name.lastIndex) return ""
        return name.substring(lastDot + 1).lowercase(Locale.ROOT)
    }
}
