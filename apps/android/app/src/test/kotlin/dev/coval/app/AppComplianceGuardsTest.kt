package dev.coval.app

import android.content.pm.ServiceInfo
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.service.MediaFgsTypePolicy
import dev.coval.app.usb.UsbCallerUidGuard
import dev.coval.app.vfs.CvdtDataClientPool
import dev.coval.app.vfs.CvdtDataServer
import dev.coval.core.transport.CvdtHandshakeStatus
import dev.coval.core.transport.CvdtProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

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

    @Test
    fun androidTrustStoreFailsClosedWithoutContext() {
        val sampleId = "a".repeat(64)
        assertFalse(AndroidTrustStore.isTrusted(sampleId))
        org.junit.Assert.assertTrue(AndroidTrustStore.isRevoked(sampleId))
    }

    @Test
    fun cvdtServerRejectsUnregisteredPeerAndUnregisterClearsSession() {
        val peerId = "b".repeat(64)
        val fpA = ByteArray(32) { 0x11 }
        val fpB = ByteArray(32) { 0x22 }
        val creds = CvdtProtocol.deriveSessionCredentials(fpA, fpB, "bootA:bootB")

        val handshakeRest = ByteArray(CvdtProtocol.HANDSHAKE_BYTES - 4).apply {
            this[0] = CvdtProtocol.PROTO_VERSION
            System.arraycopy(creds.sessionId16, 0, this, 1, 16)
            System.arraycopy(creds.poolToken32, 0, this, 17, 32)
        }
        val out = ByteArrayOutputStream()
        CvdtDataServer.handleConnection(peerId, ByteArrayInputStream(handshakeRest), out)
        assertEquals(CvdtHandshakeStatus.ERR_STALE_SESSION, out.toByteArray()[0])

        CvdtDataClientPool.registerEndpoint(peerId, "192.168.1.50", 47820, creds)
        assertNotNull(CvdtDataServer.getSession(peerId))
        val newerCreds = CvdtProtocol.deriveSessionCredentials(fpA, fpB, "bootA:bootC")
        CvdtDataClientPool.registerEndpoint(peerId, "192.168.1.50", 47820, newerCreds)
        // Stale connection finally must not wipe the newer session's credentials.
        CvdtDataClientPool.unregisterEndpoint(peerId, creds)
        assertNotNull(CvdtDataServer.getSession(peerId))
        CvdtDataClientPool.unregisterEndpoint(peerId, newerCreds)
        assertNull(CvdtDataServer.getSession(peerId))
    }

    @Test
    fun cvdtRetryBackoffAndTransientClassificationMatchContract() {
        org.junit.Assert.assertArrayEquals(
            longArrayOf(100L, 300L, 800L),
            CvdtDataClientPool.TRANSIENT_RETRY_BACKOFF_MS
        )
        org.junit.Assert.assertTrue(CvdtDataClientPool.isTransientError(dev.coval.core.transport.CovalFsError.ESTALE))
        org.junit.Assert.assertTrue(CvdtDataClientPool.isTransientError(dev.coval.core.transport.CovalFsError.ETIMEDOUT))
        org.junit.Assert.assertTrue(CvdtDataClientPool.isTransientError(dev.coval.core.transport.CovalFsError.EBUSY))
        assertFalse(CvdtDataClientPool.isTransientError(dev.coval.core.transport.CovalFsError.ENOENT))
        assertFalse(CvdtDataClientPool.isTransientError(dev.coval.core.transport.CovalFsError.EACCES))
        assertFalse(CvdtDataClientPool.isTransientError(dev.coval.core.transport.CovalFsError.EIO))
    }
}
