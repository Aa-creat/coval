package dev.coval.app

import dev.coval.app.service.AndroidLocalVfsHandler
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class AndroidLocalVfsHandlerTest {

    @Test
    fun writeChunkAtOffsetZeroPreservesTailUnlessTruncateTrue() {
        val dir = Files.createTempDirectory("coval-vfs-write").toFile()
        try {
            val file = File(dir, "sample.bin")
            file.writeBytes("0123456789".toByteArray())

            AndroidLocalVfsHandler.writeChunkToFile(file, 0L, "ABCD".toByteArray(), truncate = false)
            assertEquals("ABCD456789", file.readText())

            AndroidLocalVfsHandler.writeChunkToFile(file, 0L, "XY".toByteArray(), truncate = true)
            assertEquals("XY", file.readText())

            AndroidLocalVfsHandler.writeChunkToFile(file, 0L, ByteArray(0), truncate = true)
            assertEquals(0L, file.length())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun deleteSafeWithinRootUnlinksSymlinkWithoutDeletingExternalTarget() {
        val root = Files.createTempDirectory("coval-vfs-root").toFile()
        val outside = Files.createTempDirectory("coval-vfs-outside").toFile()
        try {
            val secret = File(outside, "keep.txt").apply { writeText("do-not-delete") }
            val subDir = File(root, "nested").apply { mkdirs() }
            val linkPath = File(subDir, "escape-link").toPath()
            val symlinkCreated = runCatching { Files.createSymbolicLink(linkPath, outside.toPath()); true }.getOrDefault(false)

            val rootPrefix = root.canonicalPath + File.separator
            val deleted = AndroidLocalVfsHandler.deleteSafeWithinRoot(rootPrefix, subDir)
            assertTrue(deleted)
            assertFalse(subDir.exists())
            assertTrue("External directory must remain intact", outside.exists())
            assertTrue("External file must remain intact", secret.exists())
            assertEquals("do-not-delete", secret.readText())
            if (symlinkCreated) {
                assertFalse(Files.exists(linkPath))
            }
        } finally {
            root.deleteRecursively()
            outside.deleteRecursively()
        }
    }
}
