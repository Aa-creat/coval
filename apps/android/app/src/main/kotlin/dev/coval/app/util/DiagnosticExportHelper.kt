package dev.coval.app.util

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import kotlinx.coroutines.CancellationException
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class DiagnosticExportResult(
    val file: File,
    val lineCount: Int,
    val byteCount: Int
)

object DiagnosticExportHelper {
    private const val DIR_NAME = "coval_diagnostics"
    private const val FILE_PREFIX = "coval-diagnostic-"
    private const val FILE_SUFFIX = ".jsonl"
    private const val MAX_RETAINED_FILES = 5

    fun writeSnapshotFile(
        cacheDir: File,
        jsonlContent: String,
        nowEpochMs: Long = System.currentTimeMillis()
    ): DiagnosticExportResult {
        val dir = File(cacheDir, DIR_NAME)
        if (!dir.exists() && !dir.mkdirs()) {
            throw IllegalStateException("Unable to create diagnostics cache directory")
        }
        val stamp = formatUtcTimestamp(nowEpochMs)
        val existingMaxSeq = dir.listFiles { f ->
            f.isFile && f.name.startsWith("$FILE_PREFIX$stamp") && f.name.endsWith(FILE_SUFFIX)
        }?.maxOfOrNull { parseSnapshotOrderKey(it.name).second }
        val target = if (existingMaxSeq == null) {
            File(dir, "$FILE_PREFIX$stamp$FILE_SUFFIX")
        } else {
            val nextSeq = (existingMaxSeq + 1).coerceAtMost(99)
            val padded = nextSeq.toString().padStart(2, '0')
            File(dir, "$FILE_PREFIX$stamp-$padded$FILE_SUFFIX")
        }
        val bytes = jsonlContent.toByteArray(Charsets.UTF_8)
        target.writeBytes(bytes)
        target.setLastModified(nowEpochMs)
        pruneOldSnapshots(dir)
        val lines = jsonlContent.lineSequence().count { it.isNotBlank() }
        return DiagnosticExportResult(file = target, lineCount = lines, byteCount = bytes.size)
    }

    fun buildShareChooserIntent(context: Context, snapshotFile: File): Intent {
        val authority = "${context.packageName}.clipfileprovider"
        val uri = FileProvider.getUriForFile(context, authority, snapshotFile)
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, snapshotFile.name)
            clipData = ClipData.newUri(context.contentResolver, snapshotFile.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(sendIntent, "分享脱敏诊断记录")
        if (context !is Activity) {
            chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return chooser
    }

    suspend fun exportAndShare(
        context: Context,
        logger: dev.coval.core.session.BlackBoxLogger,
        monoMs: Long
    ): Pair<String?, String> {
        val res = try {
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                logger.log(monoMs, "info", "system", "user_diagnostic_snapshot")
                writeSnapshotFile(context.cacheDir, logger.exportCombinedJsonl())
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            return null to "导出诊断记录失败"
        }
        val shared = try {
            context.startActivity(buildShareChooserIntent(context, res.file))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
        val summary = "已导出诊断记录（${res.lineCount} 条）"
        val toast = if (shared) "已生成诊断记录，可选择应用保存或分享" else summary
        return summary to toast
    }

    private fun pruneOldSnapshots(dir: File) {
        val files = dir.listFiles { f ->
            f.isFile && f.name.startsWith(FILE_PREFIX) && f.name.endsWith(FILE_SUFFIX)
        } ?: return
        if (files.size <= MAX_RETAINED_FILES) return
        files.sortedWith(
            compareByDescending<File> { it.lastModified() }
                .thenByDescending { parseSnapshotOrderKey(it.name).first }
                .thenByDescending { parseSnapshotOrderKey(it.name).second }
        )
            .drop(MAX_RETAINED_FILES)
            .forEach { it.delete() }
    }

    private fun parseSnapshotOrderKey(fileName: String): Pair<String, Int> {
        val core = fileName.removePrefix(FILE_PREFIX).removeSuffix(FILE_SUFFIX)
        val parts = core.split('-')
        return if (parts.size >= 4) {
            val seq = parts.last().toIntOrNull() ?: 0
            parts.dropLast(1).joinToString("-") to seq
        } else {
            core to 0
        }
    }

    private fun formatUtcTimestamp(epochMs: Long): String {
        val fmt = SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return fmt.format(Date(epochMs))
    }
}
