package dev.coval.core.transport

import kotlinx.serialization.Serializable

@Serializable
data class ClipboardPushPayload(
    val text: String,
    val sha256: String,
    val sourceDeviceName: String,
    val isSensitive: Boolean,
    val imageB64: String? = null,
    val mimeType: String? = null,
    val historySync: Boolean = false,
    val blobPath: String? = null,
    val blobSize: Long = 0L,
    val sourcePeerId: String? = null,
    val clipSeq: Long = 0L
)

@Serializable
data class ClipboardAckPayload(
    val sourcePeerId: String,
    val clipSeq: Long,
    val applied: Boolean
)

@Serializable
data class NotificationEventPayload(
    val key: String,
    val action: String,
    val packageName: String,
    val appName: String,
    val title: String,
    val text: String,
    val postTimeMs: Long,
    val canReply: Boolean,
    val priorityRank: Int = 1,
    val isPinned: Boolean = false,
    val isSilent: Boolean = false
)

@Serializable
data class NotificationActionPayload(
    val key: String,
    val action: String,
    val replyText: String? = null
)

@Serializable
data class VfsListRequestPayload(
    val path: String,
    val cursor: Int = 0,
    val limit: Int = 1024
)

@Serializable
data class VfsStatResultPayload(
    val path: String,
    val ok: Boolean,
    val exists: Boolean,
    val isDirectory: Boolean,
    val sizeBytes: Long,
    val modifiedMs: Long,
    val error: String? = null,
    val totalBytes: Long = 0L,
    val freeBytes: Long = 0L
)

@Serializable
data class ImeCommitPayload(
    val castSessionId: String,
    val inputSeq: Long,
    val text: String
)

@Serializable
data class ImeKeyPayload(
    val castSessionId: String,
    val inputSeq: Long,
    val key: String,
    val mods: List<String>? = null
)

@Serializable
data class ImeActionPayload(
    val castSessionId: String,
    val inputSeq: Long,
    val action: String,
    val waitClipSeq: Long = 0L
)

@Serializable
data class ImeStatePayload(
    val focused: Boolean,
    val inputSensitive: Boolean = false,
    val isDefaultIme: Boolean = false,
    val hideSoftInput: Boolean = false,
    val inputType: Int = 0,
    val imeOptions: Int = 0
)
