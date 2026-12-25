package dev.coval.core.media

object CovalRtcNative {
    init {
        System.loadLibrary("coval_rtc")
    }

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
}
