package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Test

class LiveTlsPeerSummaryTest {
    @Test
    fun negotiatedTlsSummary_formatsProtocolAndCipherSuite() {
        val peer = LiveTlsPeer(
            remoteDeviceId = "0123456789abcdef",
            remoteSpkiFingerprint = ByteArray(32) { it.toByte() },
            protocol = "TLSv1.3",
            cipherSuite = "TLS_AES_256_GCM_SHA384"
        )

        assertEquals("TLSv1.3/TLS_AES_256_GCM_SHA384", peer.negotiatedTlsSummary())
    }
}
