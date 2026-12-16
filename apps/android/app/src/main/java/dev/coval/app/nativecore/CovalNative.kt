package dev.coval.app.nativecore

object CovalNative {
    val loaded: Boolean = try {
        System.loadLibrary("coval_ffi")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    external fun nativeStartNode(
        dataDir: String,
        downloadDir: String,
        vfsRoot: String,
        deviceName: String,
        osName: String,
    ): String

    external fun nativeStopNode()

    external fun nativeConnectPeer(
        host: String,
        port: Int,
        expectedFingerprintHex: String,
    ): String

    external fun nativeConnectAny(
        hostsJson: String,
        port: Int,
        expectedFingerprintHex: String,
    ): String

    external fun nativeApprovePairing(fingerprintHex: String): Boolean

    external fun nativeRejectPairing(fingerprintHex: String)

    external fun nativeSendClipboard(text: String): Boolean

    external fun nativeSendFile(filePath: String, fileName: String): Boolean

    external fun nativePollEvents(): String

    external fun nativeListTrustedDevices(): String

    external fun nativeRevokeDevice(fingerprintHex: String): Boolean
}
