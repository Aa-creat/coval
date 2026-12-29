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

    @Test
    fun safExifThumbnailExtractorValidatesEoiAndOverflow() {
        fun buildExifJpeg(thumb: ByteArray, le: Boolean, overrideLen: Long? = null): ByteArray {
            val tiff = ByteArray(44 + thumb.size)
            fun w16(o: Int, v: Int) {
                if (le) { tiff[o] = (v and 0xFF).toByte(); tiff[o + 1] = ((v ushr 8) and 0xFF).toByte() }
                else { tiff[o] = ((v ushr 8) and 0xFF).toByte(); tiff[o + 1] = (v and 0xFF).toByte() }
            }
            fun w32(o: Int, v: Long) {
                if (le) { w16(o, (v and 0xFFFF).toInt()); w16(o + 2, ((v ushr 16) and 0xFFFF).toInt()) }
                else { w16(o, ((v ushr 16) and 0xFFFF).toInt()); w16(o + 2, (v and 0xFFFF).toInt()) }
            }
            val mark = if (le) 'I'.code.toByte() else 'M'.code.toByte()
            tiff[0] = mark; tiff[1] = mark; w16(2, 42); w32(4, 8L)
            w16(8, 0); w32(10, 14L); w16(14, 2)
            w16(16, 0x0201); w16(18, 4); w32(20, 1L); w32(24, 44L)
            w16(28, 0x0202); w16(30, 4); w32(32, 1L); w32(36, overrideLen ?: thumb.size.toLong())
            w32(40, 0L); System.arraycopy(thumb, 0, tiff, 44, thumb.size)
            val app1Len = 6 + tiff.size
            val out = ByteArray(2 + 2 + 2 + app1Len + 2)
            out[0] = 0xFF.toByte(); out[1] = 0xD8.toByte(); out[2] = 0xFF.toByte(); out[3] = 0xE1.toByte()
            val segLen = 2 + app1Len
            out[4] = ((segLen ushr 8) and 0xFF).toByte(); out[5] = (segLen and 0xFF).toByte()
            "Exif\u0000\u0000".toByteArray().copyInto(out, 6)
            tiff.copyInto(out, 12)
            out[out.size - 2] = 0xFF.toByte(); out[out.size - 1] = 0xD9.toByte()
            return out
        }

        val validThumb = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x11, 0x22, 0xFF.toByte(), 0xD9.toByte())
        org.junit.Assert.assertArrayEquals(validThumb, dev.coval.app.vfs.CovalSafThumbnailHelper.extractEmbeddedJpegFromExif(buildExifJpeg(validThumb, true)))
        org.junit.Assert.assertArrayEquals(validThumb, dev.coval.app.vfs.CovalSafThumbnailHelper.extractEmbeddedJpegFromExif(buildExifJpeg(validThumb, false)))

        val truncated = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x11, 0x22)
        assertNull(dev.coval.app.vfs.CovalSafThumbnailHelper.extractEmbeddedJpegFromExif(buildExifJpeg(truncated, true)))
        assertNull(dev.coval.app.vfs.CovalSafThumbnailHelper.extractEmbeddedJpegFromExif(buildExifJpeg(validThumb, true, overrideLen = 0x7FFFFFFFL)))
    }
}
