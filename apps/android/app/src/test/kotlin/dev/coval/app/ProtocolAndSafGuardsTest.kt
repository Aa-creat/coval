package dev.coval.app

import dev.coval.app.service.LinkHeartbeat
import dev.coval.app.service.RemoteVfsStat
import dev.coval.app.vfs.requireExistingSafStat
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.FileNotFoundException
import java.util.Locale

class ProtocolAndSafGuardsTest {
    @Test
    fun linkHeartbeatIdMeetsMinLength8() {
        val id1 = LinkHeartbeat.formatHeartbeatId(1L)
        assertTrue("Expected id >= 8 chars, got '$id1'", id1.length >= 8)
        assertEquals("hb-00000001", id1)

        val prev = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG"))
            assertEquals("hb-00000001", LinkHeartbeat.formatHeartbeatId(1L))
        } finally {
            Locale.setDefault(prev)
        }
    }

    @Test
    fun safQueryDocumentThrowsFileNotFoundWhenRemoteStatMissingOrNotExists() {
        var threwMissing = false
        try {
            requireExistingSafStat("/missing.txt", RemoteVfsStat(ok = true, exists = false, isDirectory = false, sizeBytes = 0L, modifiedMs = 0L))
        } catch (_: FileNotFoundException) {
            threwMissing = true
        }
        assertTrue("Expected FileNotFoundException when exists == false", threwMissing)

        var threwNull = false
        try {
            requireExistingSafStat("/unreachable.txt", null)
        } catch (_: FileNotFoundException) {
            threwNull = true
        }
        assertTrue("Expected FileNotFoundException when stat == null", threwNull)

        var threwNotOk = false
        try {
            requireExistingSafStat("/error.txt", RemoteVfsStat(ok = false, exists = true, isDirectory = false, sizeBytes = 42L, modifiedMs = 1000L))
        } catch (_: FileNotFoundException) {
            threwNotOk = true
        }
        assertTrue("Expected FileNotFoundException when ok == false even if exists == true", threwNotOk)

        val valid = RemoteVfsStat(ok = true, exists = true, isDirectory = false, sizeBytes = 42L, modifiedMs = 1000L)
        assertEquals(valid, requireExistingSafStat("/real.txt", valid))
    }
}
