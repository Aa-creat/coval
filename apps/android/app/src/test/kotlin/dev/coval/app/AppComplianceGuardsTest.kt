package dev.coval.app

import android.content.pm.ServiceInfo
import dev.coval.app.service.MediaFgsTypePolicy
import dev.coval.app.usb.UsbCallerUidGuard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AppComplianceGuardsTest {
    @Test
    fun usbCallerGuardAllowsOnlyShellRootAndSelf() {
        val selfUid = 10312
        UsbCallerUidGuard.enforceShellOrSelf(callingUid = 2000, selfUid = selfUid)
        UsbCallerUidGuard.enforceShellOrSelf(callingUid = 0, selfUid = selfUid)
        UsbCallerUidGuard.enforceShellOrSelf(callingUid = selfUid, selfUid = selfUid)

        assertThrows(SecurityException::class.java) {
            UsbCallerUidGuard.enforceShellOrSelf(callingUid = 10455, selfUid = selfUid)
        }
    }

    @Test
    fun mediaFgsDynamicMaskNeverIncludesUnauthorizedTypes() {
        val projectionOnly = MediaFgsTypePolicy.computeDynamicTypeMask(
            hasActiveMediaProjectionToken = true,
            isCameraStreamingAndGranted = false,
            isMicStreamingAndGranted = false
        )
        assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION, projectionOnly)

        val projectionAndMic = MediaFgsTypePolicy.computeDynamicTypeMask(
            hasActiveMediaProjectionToken = true,
            isCameraStreamingAndGranted = false,
            isMicStreamingAndGranted = true
        )
        assertEquals(
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
            projectionAndMic
        )

        assertThrows(IllegalArgumentException::class.java) {
            MediaFgsTypePolicy.computeDynamicTypeMask(false, false, false)
        }
    }
}
