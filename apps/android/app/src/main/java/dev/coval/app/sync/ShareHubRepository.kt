package dev.coval.app.sync

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.UUID

enum class ShareHubKind {
    TEXT,
    IMAGE,
    FILE,
}

data class ShareHubEntry(
    val id: String,
    val kind: ShareHubKind,
    val name: String,
    val mimeType: String,
    val textContent: String? = null,
    val uriString: String? = null,
    val sizeBytes: Long = 0L,
    val createdAtMs: Long = System.currentTimeMillis(),
)

class ShareHubRepository(
    private val maxItems: Int = 50,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    private val _items = MutableStateFlow<List<ShareHubEntry>>(emptyList())
    val items: StateFlow<List<ShareHubEntry>> = _items.asStateFlow()

    @Synchronized
    fun stageText(text: String, title: String = "文本片段"): ShareHubEntry? {
        val normalized = text.trim()
        if (normalized.isEmpty()) return null
        val existing = _items.value.firstOrNull {
            it.kind == ShareHubKind.TEXT && it.textContent == normalized
        }
        if (existing != null) return existing

        val entry = ShareHubEntry(
            id = UUID.randomUUID().toString(),
            kind = ShareHubKind.TEXT,
            name = title,
            mimeType = "text/plain",
            textContent = normalized,
            sizeBytes = normalized.toByteArray(Charsets.UTF_8).size.toLong(),
            createdAtMs = nowMs(),
        )
        prependBounded(entry)
        return entry
    }

    @Synchronized
    fun stageUri(
        uriString: String,
        displayName: String,
        mimeType: String,
        sizeBytes: Long,
    ): ShareHubEntry {
        val existing = _items.value.firstOrNull { it.uriString == uriString }
        if (existing != null) return existing

        val kind = if (mimeType.startsWith("image/")) ShareHubKind.IMAGE else ShareHubKind.FILE
        val entry = ShareHubEntry(
            id = UUID.randomUUID().toString(),
            kind = kind,
            name = displayName,
            mimeType = mimeType,
            uriString = uriString,
            sizeBytes = sizeBytes,
            createdAtMs = nowMs(),
        )
        prependBounded(entry)
        return entry
    }

    @Synchronized
    fun remove(id: String) {
        _items.value = _items.value.filterNot { it.id == id }
    }

    @Synchronized
    fun clear() {
        _items.value = emptyList()
    }

    private fun prependBounded(entry: ShareHubEntry) {
        val next = listOf(entry) + _items.value
        _items.value = if (next.size > maxItems) next.take(maxItems) else next
    }

    companion object {
        val shared: ShareHubRepository by lazy { ShareHubRepository() }
    }
}
