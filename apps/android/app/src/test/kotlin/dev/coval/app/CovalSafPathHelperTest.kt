package dev.coval.app

import dev.coval.app.vfs.CovalSafPathHelper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.FileNotFoundException
import java.util.Locale

class CovalSafPathHelperTest {
    @Test
    fun parseDocIdNormalizesPosixPathAndDefaultsMissingColonToRoot() {
        assertEquals("peerA" to "/", CovalSafPathHelper.parseDocId("peerA"))
        assertEquals("peerA" to "/docs/report.pdf", CovalSafPathHelper.parseDocId("peerA:/docs//sub/../report.pdf"))
        assertEquals("peerA" to "/", CovalSafPathHelper.parseDocId("peerA:/../../"))
    }

    @Test
    fun isChildDocumentChecksPeerBoundariesAndDirectoryPrefixes() {
        assertTrue(CovalSafPathHelper.isChildDocument("peerA:/", "peerA:/docs/a.txt"))
        assertTrue(CovalSafPathHelper.isChildDocument("peerA:/docs", "peerA:/docs"))
        assertTrue(CovalSafPathHelper.isChildDocument("peerA:/docs", "peerA:/docs/sub/a.txt"))
        assertFalse(CovalSafPathHelper.isChildDocument("peerA:/docs", "peerA:/docs2/a.txt"))
        assertFalse(CovalSafPathHelper.isChildDocument("peerA:/docs", "peerB:/docs/a.txt"))
    }

    @Test
    fun buildDocumentPathConstructsAncestorsFromRootOrParentAndRejectsNonChild() {
        val (rootId, fromRoot) = CovalSafPathHelper.buildDocumentPath(null, "peerA:/a/b/c.txt")
        assertEquals("peerA", rootId)
        assertEquals(listOf("peerA:/", "peerA:/a", "peerA:/a/b", "peerA:/a/b/c.txt"), fromRoot)

        val (nestedRoot, fromParent) = CovalSafPathHelper.buildDocumentPath("peerA:/a", "peerA:/a/b/c.txt")
        assertNull(nestedRoot)
        assertEquals(listOf("peerA:/a", "peerA:/a/b", "peerA:/a/b/c.txt"), fromParent)

        var threw = false
        try {
            CovalSafPathHelper.buildDocumentPath("peerA:/docs", "peerA:/other/file.txt")
        } catch (_: FileNotFoundException) {
            threw = true
        }
        assertTrue("Expected FileNotFoundException for non-child path", threw)
    }

    @Test
    fun resolveChildAndRenamePathsRejectTraversalAndIllegalNames() {
        assertEquals("/notes.txt", CovalSafPathHelper.resolveChildPath("/", "notes.txt"))
        assertEquals("/docs/notes.txt", CovalSafPathHelper.resolveChildPath("/docs/", "notes.txt"))
        assertEquals("/docs/renamed.txt", CovalSafPathHelper.resolveRenamePath("/docs/old.txt", "renamed.txt"))
        assertEquals("/top2.txt", CovalSafPathHelper.resolveRenamePath("/top.txt", "top2.txt"))

        val invalidNames = listOf("", "   ", ".", "..", "a/b", "a\\b", "bad\u0000name")
        invalidNames.forEach { bad ->
            var childFailed = false
            try {
                CovalSafPathHelper.resolveChildPath("/docs", bad)
            } catch (_: IllegalArgumentException) {
                childFailed = true
            }
            assertTrue("Expected resolveChildPath to reject '$bad'", childFailed)
        }

        var rootRenameFailed = false
        try {
            CovalSafPathHelper.resolveRenamePath("/", "renamed")
        } catch (_: IllegalArgumentException) {
            rootRenameFailed = true
        }
        assertTrue("Expected root rename to fail", rootRenameFailed)
    }

    @Test
    fun extractLowercaseExtensionHandlesDotfilesAndLocaleIndependence() {
        val prev = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"))
            assertEquals("ini", CovalSafPathHelper.extractLowercaseExtension("CONFIG.INI"))
        } finally {
            Locale.setDefault(prev)
        }
        assertEquals("", CovalSafPathHelper.extractLowercaseExtension(".gitignore"))
        assertEquals("", CovalSafPathHelper.extractLowercaseExtension("README"))
        assertEquals("", CovalSafPathHelper.extractLowercaseExtension("trailing."))
        assertEquals("gz", CovalSafPathHelper.extractLowercaseExtension("archive.tar.GZ"))
    }
}
