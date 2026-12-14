package dev.coval.app

import dev.coval.app.doctor.OemRomKind
import dev.coval.app.doctor.PermissionDoctor
import dev.coval.app.model.PermissionSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PermissionDoctorTest {
    @Test
    fun detectsOemRomsAndBuildsRestrictedSettingsGuidance() {
        assertEquals(OemRomKind.HYPEROS, PermissionDoctor.detectOemRom("Xiaomi", "Redmi", "HyperOS 2.0"))
        assertEquals(OemRomKind.COLOROS, PermissionDoctor.detectOemRom("OnePlus", "OnePlus", "ColorOS"))
        assertEquals(OemRomKind.ORIGINOS, PermissionDoctor.detectOemRom("vivo", "iQOO", "PD2324"))
        assertEquals(OemRomKind.ONEUI, PermissionDoctor.detectOemRom("samsung", "samsung", "SM-S928B"))
        assertEquals(OemRomKind.AOSP, PermissionDoctor.detectOemRom("Google", "google", "Pixel 9"))

        val missingPerms = PermissionSnapshot(
            postNotifications = true,
            notificationListener = false,
            allFilesAccess = false,
            batteryUnrestricted = false,
            systemOverlay = false,
        )
        val report = PermissionDoctor.buildReport(missingPerms, OemRomKind.HYPEROS, android13PlusSideload = true)
        assertFalse(report.tier1CoreReady)
        assertTrue(report.needsRestrictedSettingsGuide)
        assertTrue(report.oemGuidance.any { it.contains("自启动") })

        val readyPerms = missingPerms.copy(notificationListener = true, allFilesAccess = true)
        val readyReport = PermissionDoctor.buildReport(readyPerms, OemRomKind.AOSP, android13PlusSideload = true)
        assertTrue(readyReport.tier1CoreReady)
        assertFalse(readyReport.needsRestrictedSettingsGuide)
        assertTrue(readyReport.items.any { it.id == "sms_opt_in" && !it.granted })
        assertTrue(readyReport.items.any { it.id == "call_alert_opt_in" && !it.granted })
    }
}
