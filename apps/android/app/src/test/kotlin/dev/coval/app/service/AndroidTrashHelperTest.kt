package dev.coval.app.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class AndroidTrashHelperTest {

    @Test
    fun movesRegularFileToRecoverableTrashInsteadOfPermanentDelete() {
        val root = Files.createTempDirectory("coval-android-trash").toFile()
        try {
            val file = File(root, "Downloads/report.txt").apply {
                parentFile?.mkdirs()
                writeText("important content")
            }

            val ok = AndroidTrashHelper.moveToTrashWithinRoot(
                context = null,
                rootDir = root,
                target = file,
                nowMs = 1_700_000_000_000L,
            )

            assertTrue(ok)
            assertFalse(file.exists())
            val trashed = File(root, "${AndroidTrashHelper.TRASH_DIR_NAME}/1700000000000-report.txt")
            assertTrue(trashed.isFile)
            assertEquals("important content", trashed.readText())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun movesDirectoryIntactAndHandlesCollisions() {
        val root = Files.createTempDirectory("coval-android-trash-dir").toFile()
        try {
            val first = File(root, "a/notes.txt").apply { parentFile?.mkdirs(); writeText("v1") }
            val second = File(root, "b/notes.txt").apply { parentFile?.mkdirs(); writeText("v2") }
            val folder = File(root, "Photos/Trip").apply { mkdirs() }
            File(folder, "img.jpg").writeText("jpeg")

            assertTrue(AndroidTrashHelper.moveToTrashWithinRoot(null, root, first, nowMs = 42L))
            assertTrue(AndroidTrashHelper.moveToTrashWithinRoot(null, root, second, nowMs = 42L))
            assertTrue(AndroidTrashHelper.moveToTrashWithinRoot(null, root, folder, nowMs = 42L))

            assertFalse(first.exists())
            assertFalse(second.exists())
            assertFalse(folder.exists())

            val trashDir = File(root, AndroidTrashHelper.TRASH_DIR_NAME)
            assertEquals("v1", File(trashDir, "42-notes.txt").readText())
            assertEquals("v2", File(trashDir, "42-1-notes.txt").readText())
            assertEquals("jpeg", File(trashDir, "42-Trip/img.jpg").readText())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun deletingInsideTrashPermanentlyRemovesAndProtectsTrashRoot() {
        val root = Files.createTempDirectory("coval-android-trash-empty").toFile()
        try {
            val trashDir = File(root, AndroidTrashHelper.TRASH_DIR_NAME).apply { mkdirs() }
            val item = File(trashDir, "100-old.txt").apply { writeText("old") }

            assertFalse(AndroidTrashHelper.moveToTrashWithinRoot(null, root, trashDir))
            assertTrue(trashDir.isDirectory)

            assertTrue(AndroidTrashHelper.moveToTrashWithinRoot(null, root, item))
            assertFalse(item.exists())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun rejectsPathOutsideRoot() {
        val root = Files.createTempDirectory("coval-android-trash-root").toFile()
        val outside = Files.createTempDirectory("coval-android-trash-outside").toFile()
        try {
            val foreignFile = File(outside, "secret.txt").apply { writeText("do not touch") }
            val ok = AndroidTrashHelper.moveToTrashWithinRoot(null, root, foreignFile)
            assertFalse(ok)
            assertTrue(foreignFile.exists())
        } finally {
            root.deleteRecursively()
            outside.deleteRecursively()
        }
    }
}
