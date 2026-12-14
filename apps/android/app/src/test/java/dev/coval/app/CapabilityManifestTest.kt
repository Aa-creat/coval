package dev.coval.app

import dev.coval.app.model.CapabilityEvaluator
import dev.coval.app.model.CapabilityTier
import dev.coval.app.model.InputInjectMode
import dev.coval.app.model.PermissionSnapshot
import dev.coval.app.model.ScreenCaptureMode
import dev.coval.app.model.WidgetsMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CapabilityManifestTest {
    @Test
    fun evaluatesTier1WithoutPrivilegesAndFallsBackGracefully() {
        val perms = PermissionSnapshot(
            postNotifications = true,
            notificationListener = true,
            allFilesAccess = true,
            batteryUnrestricted = true,
            systemOverlay = true,
            accessibilityEnabled = false,
            bridgeImeEnabled = false,
        )

        val tier1 = CapabilityEvaluator.evaluate(perms, tier2AgentConnected = false, "Pixel 9", "Android 15")
        assertEquals(CapabilityTier.TIER_1_UNPRIVILEGED, tier1.tier)
        assertTrue(tier1.vfs)
        assertTrue(tier1.shareHub)
        assertTrue(tier1.notifications)
        assertFalse(tier1.clipboardBgRead)
        assertEquals(ScreenCaptureMode.MEDIA_PROJECTION, tier1.screenMode)
        assertEquals(InputInjectMode.NONE, tier1.inputMode)

        val tier2 = CapabilityEvaluator.evaluate(perms, tier2AgentConnected = true, "Pixel 9", "Android 15")
        assertEquals(CapabilityTier.TIER_2_PRIVILEGED_AGENT, tier2.tier)
        assertTrue(tier2.clipboardBgRead)
        assertEquals(ScreenCaptureMode.SHELL_VIRTUAL_DISPLAY, tier2.screenMode)
        assertEquals(InputInjectMode.SHELL_INJECT, tier2.inputMode)
        assertEquals(WidgetsMode.HOST_STREAMING, tier2.widgetsMode)

        val fallback = CapabilityEvaluator.evaluate(perms, tier2AgentConnected = false, "Pixel 9", "Android 15")
        assertEquals(CapabilityTier.TIER_1_UNPRIVILEGED, fallback.tier)
        assertTrue(fallback.shareHub)
        assertTrue(fallback.notifications)
        assertFalse(fallback.smsCalls)

        val optInComms = CapabilityEvaluator.evaluate(
            perms.copy(smsAccess = true, contactsAccess = true),
            tier2AgentConnected = false,
            "Pixel 9",
            "Android 15",
        )
        assertTrue(optInComms.smsCalls)
    }
}
