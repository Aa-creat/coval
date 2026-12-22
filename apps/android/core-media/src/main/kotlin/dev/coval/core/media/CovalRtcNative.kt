package dev.coval.core.media

object CovalRtcNative {
    init {
        System.loadLibrary("coval_rtc")
    }

    external fun nativeInitLowLatencySctp()
    external fun nativeRegisterLocalIpNetwork(ipAddress: String, networkHandle: Long)
    external fun nativeOpusVersion(): String
}
