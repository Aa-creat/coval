package dev.coval.app

import android.content.pm.ServiceInfo
import dev.coval.app.service.MediaFgsTypePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class MediaFgsPolicyTest {

    @Test
    fun `computeAuthorizedTypeMask gates camera and mic bits on runtime permissions`() {
        val projectionOnly = MediaFgsTypePolicy.computeAuthorizedTypeMask(
            hasActiveMediaProjectionToken = true,
            wantsCamera = true,
            hasCameraPermission = false,
            wantsMic = true,
            hasRecordAudioPermission = false
        )
        assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION, projectionOnly)

        val projectionAndMic = MediaFgsTypePolicy.computeAuthorizedTypeMask(
            hasActiveMediaProjectionToken = true,
            wantsCamera = false,
            hasCameraPermission = false,
            wantsMic = true,
            hasRecordAudioPermission = true
        )
        assertEquals(
            ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE,
            projectionAndMic
        )

        val cameraOnly = MediaFgsTypePolicy.computeAuthorizedTypeMask(
            hasActiveMediaProjectionToken = false,
            wantsCamera = true,
            hasCameraPermission = true,
            wantsMic = true,
            hasRecordAudioPermission = true
        )
        assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA, cameraOnly)
    }

    @Test
    fun `computeAuthorizedTypeMask throws when no authorized capability remains`() {
        assertThrows(IllegalArgumentException::class.java) {
            MediaFgsTypePolicy.computeAuthorizedTypeMask(
                hasActiveMediaProjectionToken = false,
                wantsCamera = true,
                hasCameraPermission = false,
                wantsMic = true,
                hasRecordAudioPermission = false
            )
        }
    }

    @Test
    fun `shouldStartAudioCapture requires RECORD_AUDIO mic extra and projection to match FGS microphone bit`() {
        assertTrue(
            MediaFgsTypePolicy.shouldStartAudioCapture(
                hasRecordAudioPermission = true,
                hasMicExtra = true,
                hasProjection = true
            )
        )
        assertFalse(
            MediaFgsTypePolicy.shouldStartAudioCapture(
                hasRecordAudioPermission = false,
                hasMicExtra = true,
                hasProjection = true
            )
        )
        assertFalse(
            MediaFgsTypePolicy.shouldStartAudioCapture(
                hasRecordAudioPermission = true,
                hasMicExtra = false,
                hasProjection = true
            )
        )
        assertFalse(
            MediaFgsTypePolicy.shouldStartAudioCapture(
                hasRecordAudioPermission = true,
                hasMicExtra = true,
                hasProjection = false
            )
        )
        assertFalse(
            MediaFgsTypePolicy.shouldStartAudioCapture(
                hasRecordAudioPermission = true,
                hasMicExtra = false,
                hasProjection = false
            )
        )
    }
}
