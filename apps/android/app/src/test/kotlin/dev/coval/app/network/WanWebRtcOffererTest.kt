package dev.coval.app.network

import dev.coval.core.media.RtcDataChannelCallback
import dev.coval.core.media.RtcPeerCallback
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WanWebRtcOffererTest {

    private class FakeRtcOfferDriver(
        var nativeReady: Boolean = true,
        var setLocalOk: Boolean = true,
        var setRemoteOk: Boolean = true,
        var emitOfferOnSetLocal: Boolean = true,
        var localCandidatesToEmit: List<WanIceCandidate> = listOf(
            WanIceCandidate("candidate:1 1 UDP 2122252543 192.168.1.10 54321 typ host", "0")
        ),
        var openChannelOnSetRemote: Boolean = true,
        var failIceOnSetRemote: Boolean = false,
        var earlyMessageOnOpen: ByteArray? = null
    ) : WanRtcOfferDriver {
        var peerCallback: RtcPeerCallback? = null
        var dcCallback: RtcDataChannelCallback? = null
        val createdChannels = mutableListOf<Triple<String, Boolean, Int>>()
        val closedDataChannels = mutableListOf<Int>()
        val closedPeerConnections = mutableListOf<Int>()
        val remoteCandidatesAdded = mutableListOf<WanIceCandidate>()
        var lastIceServers: Array<String> = emptyArray()
        var peerCallbackUnregistered = false
        var dcCallbackUnregistered = false
        private var nextDcId = 10

        override fun isNativeReady(): Boolean = nativeReady

        override fun createPeerConnection(bindAddress: String?, iceServers: Array<String>): Int {
            lastIceServers = iceServers
            return 1
        }

        override fun registerPeerCallback(pcId: Int, cb: RtcPeerCallback) {
            peerCallback = cb
        }

        override fun unregisterPeerCallback(pcId: Int) {
            peerCallbackUnregistered = true
            peerCallback = null
        }

        override fun createDataChannel(pcId: Int, label: String, unordered: Boolean, maxRetransmits: Int): Int {
            createdChannels.add(Triple(label, unordered, maxRetransmits))
            return nextDcId++
        }

        override fun registerDataChannelCallback(dcId: Int, cb: RtcDataChannelCallback) {
            dcCallback = cb
        }

        override fun unregisterDataChannelCallback(dcId: Int) {
            dcCallbackUnregistered = true
            dcCallback = null
        }

        override fun setLocalDescription(pcId: Int, type: String?): Int {
            if (!setLocalOk) return -1
            if (emitOfferOnSetLocal) {
                peerCallback?.onLocalDescription(pcId, "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=offer\r\n", "offer")
                localCandidatesToEmit.forEach { c ->
                    peerCallback?.onLocalCandidate(pcId, c.candidate, c.mid)
                }
            }
            return 0
        }

        override fun setRemoteDescription(pcId: Int, sdp: String, type: String): Int {
            if (!setRemoteOk) return -1
            if (failIceOnSetRemote) {
                peerCallback?.onStateChange(pcId, 4)
            } else if (openChannelOnSetRemote) {
                dcCallback?.onOpen(10)
                earlyMessageOnOpen?.let { dcCallback?.onMessage(10, it, true) }
            }
            return 0
        }

        override fun addRemoteCandidate(pcId: Int, candidate: String, mid: String): Int {
            remoteCandidatesAdded.add(WanIceCandidate(candidate, mid))
            return 0
        }

        override fun closeDataChannel(dcId: Int): Int {
            closedDataChannels.add(dcId)
            return 0
        }

        override fun closePeerConnection(pcId: Int): Int {
            closedPeerConnections.add(pcId)
            return 0
        }
    }

    private class FakeSignalGateway(
        var turnUrls: Array<String> = arrayOf("stun:stun.cloudflare.com:3478"),
        var postResult: Boolean = true,
        var answerPayload: WanSignalPayload? = WanSignalPayload(
            type = "answer",
            sdp = "v=0\r\no=- 9 2 IN IP4 127.0.0.1\r\ns=answer\r\n",
            candidates = listOf(WanIceCandidate("candidate:2 1 UDP 2122252543 10.0.0.2 60000 typ host", "0"))
        )
    ) : WanSignalGateway {
        var lastPostedRvId: String? = null
        var lastPostedRole: String? = null
        var lastPostedJson: String? = null

        override fun currentTimeBucket(): Long = 42L
        override fun deriveRendezvousId(pairKey32: ByteArray, bucket: Long): String = "a".repeat(64)
        override fun fetchTurnIceUrls(): Array<String> = turnUrls
        override fun postSignal(rendezvousId: String, role: String, pairKey32: ByteArray, plaintextJson: String): Boolean {
            lastPostedRvId = rendezvousId
            lastPostedRole = role
            lastPostedJson = plaintextJson
            return postResult
        }

        override fun waitForSignal(rendezvousId: String, role: String, pairKey32: ByteArray, timeoutMs: Int): Pair<String, String>? {
            val payload = answerPayload ?: return null
            return rendezvousId to WanSignalCodec.encode(payload)
        }
    }

    @Test
    fun signalCodecRoundTripsSdpEscapesAndCandidates() {
        val original = WanSignalPayload(
            type = "offer",
            sdp = "v=0\r\no=- 123 2 IN IP4 127.0.0.1\r\na=fmtp:111 \"minptime=10\"\\test\r\n",
            candidates = listOf(
                WanIceCandidate("candidate:1 1 UDP 1 192.168.1.2 40000 typ host", "0"),
                WanIceCandidate("candidate:2 1 TCP 2 203.0.113.5 443 typ relay", "1")
            )
        )
        val encoded = WanSignalCodec.encode(original)
        val decoded = WanSignalCodec.decode(encoded)
        assertEquals(original, decoded)
        assertNull(WanSignalCodec.decode("{\"type\":\"offer\",\"sdp\":\"\"}"))
        assertNull(WanSignalCodec.decode("not-json"))
        assertNull(WanSignalCodec.decode("$encoded trailing"))
        assertNull(WanSignalCodec.decode("""{"type":"offer","sdp":"v=0","extra":undefined}"""))
        assertNull(WanSignalCodec.decode("""{"type":"offer","sdp":"v=0","candidates":[invalid]}"""))
        assertNull(WanSignalCodec.decode("""{"type":"offer","sdp":"\uZZZZ"}"""))
        assertNull(WanSignalCodec.decode("""{"type":"offer","sdp":"\u12"}"""))
        assertEquals(
            WanSignalPayload(type = "offer", sdp = "v=0", candidates = emptyList()),
            WanSignalCodec.decode("""{"type":"offer","sdp":"v=0","extra":null,"candidates":[]}   """)
        )
    }

    @Test
    fun executeHandshakeHappyPathCreatesThreePrSctpChannelsAndAppliesAnswer() {
        val earlyBytes = """{"v":5,"type":"ping"}""".toByteArray(Charsets.UTF_8)
        val driver = FakeRtcOfferDriver(earlyMessageOnOpen = earlyBytes)
        val gateway = FakeSignalGateway()

        val result = WanWebRtcOfferer.executeHandshake(
            pairKey32 = ByteArray(32) { 7 },
            driver = driver,
            gateway = gateway,
            explicitIceServers = arrayOf("stun:explicit.example:3478", "stun:stun.cloudflare.com:3478"),
            iceGatherDelayMs = 0L
        )

        assertNotNull(result)
        assertEquals(1, result!!.pcId)
        assertEquals(10, result.ctrlDcId)
        assertEquals(11, result.videoDcId)
        assertEquals(12, result.audioDcId)
        assertEquals(
            listOf(
                Triple("media-ctrl", false, -1),
                Triple("video-main", false, 2),
                Triple("audio-main", true, 0)
            ),
            driver.createdChannels
        )
        assertEquals(
            listOf("stun:explicit.example:3478", "stun:stun.cloudflare.com:3478"),
            driver.lastIceServers.toList()
        )
        assertEquals("offer", gateway.lastPostedRole)
        val postedOffer = WanSignalCodec.decode(gateway.lastPostedJson!!)
        assertNotNull(postedOffer)
        assertEquals("offer", postedOffer!!.type)
        assertEquals(1, postedOffer.candidates.size)
        assertEquals(1, driver.remoteCandidatesAdded.size)
        assertArrayEquals(earlyBytes, result.earlyMessages.poll())
        assertTrue(driver.closedPeerConnections.isEmpty())
    }

    @Test
    fun executeHandshakeReturnsNullWhenNativeUnavailable() {
        val driver = FakeRtcOfferDriver(nativeReady = false)
        val gateway = FakeSignalGateway()
        val result = WanWebRtcOfferer.executeHandshake(ByteArray(32), driver, gateway, iceGatherDelayMs = 0L)
        assertNull(result)
        assertTrue(driver.createdChannels.isEmpty())
    }

    @Test
    fun executeHandshakeCleansUpAllHandlesWhenPostSignalFails() {
        val driver = FakeRtcOfferDriver()
        val gateway = FakeSignalGateway(postResult = false)
        val result = WanWebRtcOfferer.executeHandshake(ByteArray(32), driver, gateway, iceGatherDelayMs = 0L)
        assertNull(result)
        assertEquals(listOf(10, 11, 12), driver.closedDataChannels)
        assertEquals(listOf(1), driver.closedPeerConnections)
        assertTrue(driver.peerCallbackUnregistered)
        assertTrue(driver.dcCallbackUnregistered)
    }

    @Test
    fun executeHandshakeCleansUpAllHandlesWhenAnswerTimesOut() {
        val driver = FakeRtcOfferDriver()
        val gateway = FakeSignalGateway(answerPayload = null)
        val result = WanWebRtcOfferer.executeHandshake(ByteArray(32), driver, gateway, iceGatherDelayMs = 0L)
        assertNull(result)
        assertEquals(listOf(10, 11, 12), driver.closedDataChannels)
        assertEquals(listOf(1), driver.closedPeerConnections)
    }

    @Test
    fun executeHandshakeAbortsAndCleansUpWhenIceFails() {
        val driver = FakeRtcOfferDriver(openChannelOnSetRemote = false, failIceOnSetRemote = true)
        val gateway = FakeSignalGateway()
        val result = WanWebRtcOfferer.executeHandshake(
            pairKey32 = ByteArray(32),
            driver = driver,
            gateway = gateway,
            iceGatherDelayMs = 0L,
            connectTimeoutMs = 2_000L
        )
        assertNull(result)
        assertEquals(listOf(10, 11, 12), driver.closedDataChannels)
        assertEquals(listOf(1), driver.closedPeerConnections)
    }

    @Test
    fun executeHandshakeCapsLocalCandidatesAt24() {
        val many = (1..40).map { WanIceCandidate("candidate:$it 1 UDP 1 192.168.1.$it 50000 typ host", "0") }
        val driver = FakeRtcOfferDriver(localCandidatesToEmit = many)
        val gateway = FakeSignalGateway()
        val result = WanWebRtcOfferer.executeHandshake(ByteArray(32), driver, gateway, iceGatherDelayMs = 0L)
        assertNotNull(result)
        val posted = WanSignalCodec.decode(gateway.lastPostedJson!!)!!
        assertEquals(24, posted.candidates.size)
    }

    @Test
    fun dialPolicyEnforcesCooldownAndResetsCleanly() {
        val policy = WanP2pDialPolicy(cooldownMs = 45_000L)
        assertTrue(policy.canAttempt("peer-a", 1_000L))
        policy.recordFailure("peer-a", 1_000L)
        assertFalse(policy.canAttempt("peer-a", 10_000L))
        assertFalse(policy.canAttempt("peer-a", 45_999L))
        assertTrue(policy.canAttempt("peer-a", 46_000L))

        policy.recordFailure("peer-a", 50_000L)
        policy.recordSuccess("peer-a")
        assertTrue(policy.canAttempt("peer-a", 50_001L))

        policy.recordFailure("peer-b", 50_000L)
        policy.resetAll()
        assertTrue(policy.canAttempt("peer-b", 50_001L))
    }

    @Test
    fun executeHandshakeCleansUpOnSetLocalOfferTimeoutAndSetRemoteFailure() {
        val failLocal = FakeRtcOfferDriver(setLocalOk = false)
        assertNull(WanWebRtcOfferer.executeHandshake(ByteArray(32), failLocal, FakeSignalGateway(), iceGatherDelayMs = 0L))
        assertEquals(listOf(10, 11, 12), failLocal.closedDataChannels)
        assertEquals(listOf(1), failLocal.closedPeerConnections)

        val noOffer = FakeRtcOfferDriver(emitOfferOnSetLocal = false)
        assertNull(
            WanWebRtcOfferer.executeHandshake(
                pairKey32 = ByteArray(32),
                driver = noOffer,
                gateway = FakeSignalGateway(),
                offerTimeoutMs = 20L,
                iceGatherDelayMs = 0L
            )
        )
        assertEquals(listOf(10, 11, 12), noOffer.closedDataChannels)
        assertEquals(listOf(1), noOffer.closedPeerConnections)

        val failRemote = FakeRtcOfferDriver(setRemoteOk = false)
        assertNull(WanWebRtcOfferer.executeHandshake(ByteArray(32), failRemote, FakeSignalGateway(), iceGatherDelayMs = 0L))
        assertEquals(listOf(10, 11, 12), failRemote.closedDataChannels)
        assertEquals(listOf(1), failRemote.closedPeerConnections)
    }
}
