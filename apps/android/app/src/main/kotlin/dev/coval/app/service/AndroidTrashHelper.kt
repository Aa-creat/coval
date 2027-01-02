package dev.coval.app.service

import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.provider.MediaStore
import java.io.File
import java.nio.file.Files

/**
 * Moves deleted local files and directories into Android's Trash / Recycle Bin instead of
 * permanently unlinking them:
 * 1. For MediaStore-indexed regular files (Android 12+ / API 31+), marks `IS_TRASHED = 1`
 *    so the item appears in Android's native system Files/Gallery Trash (30-day retention).
 * 2. For directories and non-MediaStore files (or if MediaStore does not own the file),
 *    atomically moves the item into `<externalStorageRoot>/.Trash-Coval/` with collision-safe
 *    naming so the user can recover it from any file manager.
 * 3. Deleting an item already inside `.Trash-Coval/` permanently removes it (empty trash).
 */
internal object AndroidTrashHelper {
    const val TRASH_DIR_NAME = ".Trash-Coval"

    fun moveToTrashWithinRoot(
        context: Context?,
        rootDir: File,
        target: File,
        nowMs: Long = System.currentTimeMillis(),
    ): Boolean {
        val targetPath = target.toPath()
        if (Files.isSymbolicLink(targetPath)) {
            return Files.deleteIfExists(targetPath)
        }
        if (!target.exists()) return true

        val canonRoot = runCatching { rootDir.canonicalPath }.getOrNull() ?: return false
        val rootPrefix = if (canonRoot.endsWith(File.separator)) canonRoot else "$canonRoot${File.separator}"
        val canonTarget = runCatching { target.canonicalPath }.getOrNull() ?: return false
        if (!canonTarget.startsWith(rootPrefix)) return false

        val trashDir = File(rootDir, TRASH_DIR_NAME)
        val canonTrash = runCatching { trashDir.canonicalPath }.getOrNull() ?: return false
        val trashPrefix = if (canonTrash.endsWith(File.separator)) canonTrash else "$canonTrash${File.separator}"

        // Protect the trash root folder itself from being trashed or deleted.
        if (canonTarget == canonTrash) return false

        // Deleting an item already inside .Trash-Coval permanently removes it.
        if (canonTarget.startsWith(trashPrefix)) {
            return AndroidLocalVfsHandler.deleteSafeWithinRoot(trashPrefix, target)
        }

        // Prefer native Android MediaStore Trash for indexed regular files.
        if (context != null && target.isFile) {
            if (tryMoveToMediaStoreTrash(context, canonTarget, target)) {
                return true
            }
        }

        // Fallback: move atomically into <root>/.Trash-Coval/<timestamp>-<name> on the same volume.
        if (!trashDir.exists() && !trashDir.mkdirs() && !trashDir.isDirectory) {
            return false
        }
        val dest = allocateCollisionSafeDest(trashDir, target.name, nowMs)
        if (target.renameTo(dest)) {
            return !target.exists() && dest.exists()
        }
        return runCatching {
            Files.move(targetPath, dest.toPath())
            !target.exists() && dest.exists()
        }.getOrDefault(false)
    }

    private fun allocateCollisionSafeDest(trashDir: File, originalName: String, nowMs: Long): File {
        val safeName = originalName.ifBlank { "item" }
        var candidate = File(trashDir, "$nowMs-$safeName")
        var counter = 1
        while (candidate.exists()) {
            candidate = File(trashDir, "$nowMs-$counter-$safeName")
            counter++
        }
        return candidate
    }

    @Suppress("DEPRECATION")
    private fun tryMoveToMediaStoreTrash(context: Context, canonTargetPath: String, targetFile: File): Boolean {
        return runCatching {
            val resolver = context.contentResolver ?: return false
            val collection = MediaStore.Files.getContentUri("external")
            val projection = arrayOf(MediaStore.MediaColumns._ID)
            val selection = "${MediaStore.MediaColumns.DATA} = ?"
            val selectionArgs = arrayOf(canonTargetPath)
            val itemId = resolver.query(collection, projection, selection, selectionArgs, null)?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getLong(0) else null
            } ?: return false

            val itemUri = ContentUris.withAppendedId(collection, itemId)
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.IS_TRASHED, 1)
            }
            val updated = resolver.update(itemUri, values, null, null)
            updated > 0 && !targetFile.exists()
        }.getOrDefault(false)
    }
}
