package dev.coval.app.model

enum class CapabilityTier {
    TIER_1_UNPRIVILEGED,
    TIER_2_PRIVILEGED_AGENT,
}

enum class ScreenCaptureMode {
    NONE,
    MEDIA_PROJECTION,
    SHELL_VIRTUAL_DISPLAY,
}

enum class InputInjectMode {
    NONE,
    A11Y_IME,
    SHELL_INJECT,
}

enum class WidgetsMode {
    BUILT_IN_CARDS,
    HOST_STREAMING,
}

enum class TetheringMode {
    SETTINGS_SHORTCUT,
    SHELL_DIRECT,
}

data class PermissionSnapshot(
    val postNotifications: Boolean,
    val notificationListener: Boolean,
    val allFilesAccess: Boolean,
    val batteryUnrestricted: Boolean,
    val systemOverlay: Boolean,
    val accessibilityEnabled: Boolean = false,
    val bridgeImeEnabled: Boolean = false,
    val smsAccess: Boolean = false,
    val contactsAccess: Boolean = false,
    val phoneStateAccess: Boolean = false,
)

data class CapabilityManifest(
    val tier: CapabilityTier,
    val vfs: Boolean,
    val shareHub: Boolean,
    val clipboardWrite: Boolean,
    val clipboardBgRead: Boolean,
    val notifications: Boolean,
    val screenMode: ScreenCaptureMode,
    val inputMode: InputInjectMode,
    val webcam: Boolean,
    val smsCalls: Boolean,
    val widgetsMode: WidgetsMode,
    val tetheringMode: TetheringMode,
    val deviceName: String,
    val osName: String,
    val appVersion: String = "0.1.0",
)

object CapabilityEvaluator {
    fun evaluate(
        perms: PermissionSnapshot,
        tier2AgentConnected: Boolean,
        deviceName: String,
        osName: String,
    ): CapabilityManifest {
        if (tier2AgentConnected) {
            return CapabilityManifest(
                tier = CapabilityTier.TIER_2_PRIVILEGED_AGENT,
                vfs = perms.allFilesAccess,
                shareHub = true,
                clipboardWrite = true,
                clipboardBgRead = true,
                notifications = perms.notificationListener,
                screenMode = ScreenCaptureMode.SHELL_VIRTUAL_DISPLAY,
                inputMode = InputInjectMode.SHELL_INJECT,
                webcam = true,
                smsCalls = true,
                widgetsMode = WidgetsMode.HOST_STREAMING,
                tetheringMode = TetheringMode.SHELL_DIRECT,
                deviceName = deviceName,
                osName = osName,
            )
        }

        return CapabilityManifest(
            tier = CapabilityTier.TIER_1_UNPRIVILEGED,
            vfs = perms.allFilesAccess,
            shareHub = true,
            clipboardWrite = true,
            clipboardBgRead = false,
            notifications = perms.notificationListener,
            screenMode = ScreenCaptureMode.MEDIA_PROJECTION,
            inputMode = if (perms.accessibilityEnabled || perms.bridgeImeEnabled) {
                InputInjectMode.A11Y_IME
            } else {
                InputInjectMode.NONE
            },
            webcam = true,
            smsCalls = perms.smsAccess || perms.phoneStateAccess,
            widgetsMode = WidgetsMode.BUILT_IN_CARDS,
            tetheringMode = TetheringMode.SETTINGS_SHORTCUT,
            deviceName = deviceName,
            osName = osName,
        )
    }
}
