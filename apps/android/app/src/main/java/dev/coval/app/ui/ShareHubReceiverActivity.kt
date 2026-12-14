package dev.coval.app.ui

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.widget.Toast
import dev.coval.app.sync.ShareHubRepository

class ShareHubReceiverActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val count = handleShareIntent(intent)
        val msg = if (count > 0) {
            "已将 $count 项内容放入 Coval 中转站"
        } else {
            "未检测到可中转的内容"
        }
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
        finish()
    }

    private fun handleShareIntent(intent: Intent?): Int {
        if (intent == null) return 0
        val repo = ShareHubRepository.shared
        var added = 0
        when (intent.action) {
            Intent.ACTION_SEND -> {
                val text = intent.getStringExtra(Intent.EXTRA_TEXT)
                if (!text.isNullOrBlank()) {
                    repo.stageText(text, intent.getStringExtra(Intent.EXTRA_SUBJECT) ?: "分享文本")
                    added++
                }
                val streamUri = getParcelableUri(intent, Intent.EXTRA_STREAM)
                if (streamUri != null) {
                    stageContentUri(repo, streamUri, intent.type ?: "application/octet-stream")
                    added++
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val uris = getParcelableUriList(intent, Intent.EXTRA_STREAM)
                uris.forEach { uri ->
                    stageContentUri(repo, uri, intent.type ?: "application/octet-stream")
                    added++
                }
            }
        }
        return added
    }

    private fun stageContentUri(repo: ShareHubRepository, uri: Uri, fallbackMime: String) {
        var displayName = uri.lastPathSegment ?: "shared_file"
        var size = 0L
        runCatching {
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val nameCol = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeCol = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (cursor.moveToFirst()) {
                    if (nameCol >= 0) displayName = cursor.getString(nameCol) ?: displayName
                    if (sizeCol >= 0) size = cursor.getLong(sizeCol)
                }
            }
        }
        val mime = contentResolver.getType(uri) ?: fallbackMime
        repo.stageUri(uri.toString(), displayName, mime, size)
    }

    @Suppress("DEPRECATION")
    private fun getParcelableUri(intent: Intent, key: String): Uri? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(key, Uri::class.java)
        } else {
            intent.getParcelableExtra(key)
        }
    }

    @Suppress("DEPRECATION")
    private fun getParcelableUriList(intent: Intent, key: String): List<Uri> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, Uri::class.java).orEmpty()
        } else {
            intent.getParcelableArrayListExtra<Uri>(key).orEmpty()
        }
    }
}
