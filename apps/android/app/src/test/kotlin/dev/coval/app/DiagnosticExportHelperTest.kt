package dev.coval.app

import dev.coval.app.util.DiagnosticExportHelper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class DiagnosticExportHelperTest {

    @Test
    fun writeSnapshotFilePersistsUtf8ContentAndCountsNonBlankLines() {
        val tempRoot = Files.createTempDirectory("coval-diag-test-").toFile()
        try {
            val payload = "{\"event\":\"a\"}\n\n{\"event\":\"b\",\"msg\":\"中文\"}\n"
            val result = DiagnosticExportHelper.writeSnapshotFile(tempRoot, payload, nowEpochMs = 1_767_168_000_000L)

            assertTrue(result.file.exists())
            assertTrue(result.file.name.startsWith("coval-diagnostic-"))
            assertTrue(result.file.name.endsWith(".jsonl"))
            assertEquals(2, result.lineCount)
            assertEquals(payload, result.file.readText(Charsets.UTF_8))
            assertEquals(payload.toByteArray(Charsets.UTF_8).size, result.byteCount)
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun writeSnapshotFilePrunesOlderSnapshotsBeyondRetentionCap() {
        val tempRoot = Files.createTempDirectory("coval-diag-prune-").toFile()
        try {
            val baseEpoch = 1_767_168_000_000L
            for (i in 0 until 7) {
                DiagnosticExportHelper.writeSnapshotFile(
                    tempRoot,
                    "{\"idx\":$i}\n",
                    nowEpochMs = baseEpoch + i * 1_000L
                )
            }
            val dir = File(tempRoot, "coval_diagnostics")
            val retained = dir.listFiles()?.map { it.name }?.sorted().orEmpty()
            assertEquals(5, retained.size)
            assertTrue(retained.last().endsWith("06-000.jsonl"))
        } finally {
            tempRoot.deleteRecursively()
        }
    }

    @Test
    fun writeSnapshotFileRetainsNewestSnapshotsOnSameTimestampCollisions() {
        val tempRoot = Files.createTempDirectory("coval-diag-collision-").toFile()
        try {
            val sameEpoch = 1_767_168_000_000L
            val createdNames = mutableListOf<String>()
            for (i in 0 until 12) {
                val res = DiagnosticExportHelper.writeSnapshotFile(
                    tempRoot,
                    "{\"collision\":$i}\n",
                    nowEpochMs = sameEpoch
                )
                createdNames += res.file.name
            }
            val dir = File(tempRoot, "coval_diagnostics")
            val retained = dir.listFiles()?.map { it.name }?.toSet().orEmpty()
            val expectedNewest = createdNames.takeLast(5).toSet()
            assertEquals(5, retained.size)
            assertEquals(expectedNewest, retained)
            assertTrue(retained.any { it.endsWith("-11.jsonl") })
            assertTrue(retained.none { it == createdNames.first() })
        } finally {
            tempRoot.deleteRecursively()
        }
    }
}
