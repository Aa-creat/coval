package dev.coval.core.media

import java.util.concurrent.ConcurrentHashMap

interface RtcPeerCallback {
    fun onLocalDescription(pcId: Int, sdp: String, type: String)
    fun onLocalCandidate(pcId: Int, candidate: String, mid: String)
    fun onStateChange(pcId: Int, state: Int)
    fun onIncomingDataChannel(pcId: Int, dcId: Int, label: String)
}

interface RtcDataChannelCallback {
    fun onOpen(dcId: Int)
    fun onClosed(dcId: Int)
    fun onMessage(dcId: Int, payload: ByteArray, isBinary: Boolean)
}

object CovalRtcNative {
    private val peerCallbacks = ConcurrentHashMap<Int, RtcPeerCallback>()
    private val dcCallbacks = ConcurrentHashMap<Int, RtcDataChannelCallback>()

    init {
        System.loadLibrary("coval_rtc")
        nativeRegisterGlobalCallbackHost(this)
    }

    fun registerPeerCallback(pcId: Int, cb: RtcPeerCallback) {
        peerCallbacks[pcId] = cb
    }

    fun unregisterPeerCallback(pcId: Int) {
        peerCallbacks.remove(pcId)
    }

    fun registerDataChannelCallback(dcId: Int, cb: RtcDataChannelCallback) {
        dcCallbacks[dcId] = cb
    }

    fun unregisterDataChannelCallback(dcId: Int) {
        dcCallbacks.remove(dcId)
    }

    @Suppress("unused")
    fun dispatchLocalDescription(pcId: Int, sdp: String, type: String) {
        peerCallbacks[pcId]?.onLocalDescription(pcId, sdp, type)
    }

    @Suppress("unused")
    fun dispatchLocalCandidate(pcId: Int, candidate: String, mid: String) {
        peerCallbacks[pcId]?.onLocalCandidate(pcId, candidate, mid)
    }

    @Suppress("unused")
    fun dispatchStateChange(pcId: Int, state: Int) {
        peerCallbacks[pcId]?.onStateChange(pcId, state)
    }

    @Suppress("unused")
    fun dispatchDataChannel(pcId: Int, dcId: Int, label: String) {
        peerCallbacks[pcId]?.onIncomingDataChannel(pcId, dcId, label)
    }

    @Suppress("unused")
    fun dispatchDataChannelOpen(dcId: Int) {
        dcCallbacks[dcId]?.onOpen(dcId)
    }

    @Suppress("unused")
    fun dispatchDataChannelClosed(dcId: Int) {
        dcCallbacks[dcId]?.onClosed(dcId)
    }

    @Suppress("unused")
    fun dispatchDataChannelMessage(dcId: Int, payload: ByteArray, isBinary: Boolean) {
        dcCallbacks[dcId]?.onMessage(dcId, payload, isBinary)
    }

    private external fun nativeRegisterGlobalCallbackHost(host: Any)
    external fun nativeInitLowLatencySctp()
    external fun nativeRegisterLocalIpNetwork(ipAddress: String, networkHandle: Long)
    external fun nativeOpusVersion(): String

    external fun nativeCreatePeerConnection(bindAddress: String?, iceServers: Array<String>): Int
    external fun nativeSetLocalDescription(pcId: Int, type: String?): Int
    external fun nativeSetRemoteDescription(pcId: Int, sdp: String, type: String): Int
    external fun nativeAddRemoteCandidate(pcId: Int, candidate: String, mid: String): Int
    external fun nativeCreateDataChannel(
        pcId: Int,
        label: String,
        unordered: Boolean,
        maxRetransmits: Int
    ): Int
    external fun nativeSendBinary(dcId: Int, data: ByteArray, length: Int): Int
    external fun nativeGetBufferedAmount(dcId: Int): Int
    external fun nativeCloseDataChannel(dcId: Int): Int
    external fun nativeClosePeerConnection(pcId: Int): Int

    external fun nativeOpusCreateEncoder(sampleRate: Int, channels: Int, bitrateBps: Int): Long
    external fun nativeOpusEncodePcm16(
        encoderHandle: Long,
        pcm: ShortArray,
        frameSamplesPerChannel: Int,
        outPacket: ByteArray
    ): Int
    external fun nativeOpusDestroyEncoder(encoderHandle: Long)

    external fun nativeOpusCreateDecoder(sampleRate: Int, channels: Int): Long
    external fun nativeOpusDecodePcm16(
        decoderHandle: Long,
        packet: ByteArray?,
        packetLen: Int,
        outPcm: ShortArray,
        maxFrameSamplesPerChannel: Int,
        decodeFec: Boolean
    ): Int
    external fun nativeOpusDestroyDecoder(decoderHandle: Long)
}
