package dev.coval.app.network

import dev.coval.core.transport.QuickPairIncomingPrompt

data class IncomingQuickPairNotice(
    val requestId: String,
    val notificationId: Int,
    val title: String,
    val body: String,
)

/**
 * Pure policy and copy builder for background incoming same-account Quick Pair notifications
 * (#173: foreground shows dialog directly; background notifies via heads-up notification that
 * opens MainActivity to display the single-step consent dialog).
 */
object IncomingQuickPairPolicy {
    const val CHANNEL_ID = "coval_quick_pair_requests"
    const val CHANNEL_NAME = "同账号快捷配对请求"
    const val NOTIFICATION_ID = 1015

    fun shouldPostNotification(
        isAppForeground: Boolean,
        hasNotificationPermission: Boolean,
        requestId: String,
        lastNotifiedRequestId: String?,
    ): Boolean {
        if (isAppForeground || !hasNotificationPermission) return false
        val normId = requestId.trim()
        if (normId.isEmpty()) return false
        return normId != lastNotifiedRequestId?.trim()
    }

    fun resolveCallerDisplayName(prompt: QuickPairIncomingPrompt): String {
        val trimmed = prompt.callerDisplayName.trim()
        if (trimmed.isNotEmpty()) return trimmed
        val shortId = prompt.callerDeviceId.trim().take(8)
        return if (shortId.isNotEmpty()) shortId else "同账号设备"
    }

    fun buildNotice(prompt: QuickPairIncomingPrompt): IncomingQuickPairNotice {
        val caller = resolveCallerDisplayName(prompt)
        val title = if (prompt.requiresRePairConfirmation) "同账号重新配对请求" else "同账号快捷配对请求"
        val body = if (prompt.requiresRePairConfirmation) {
            "「$caller」请求重新配对（曾取消信任），点按打开确认或拒绝。"
        } else {
            "「$caller」请求快捷配对，点按打开确认或拒绝。"
        }
        return IncomingQuickPairNotice(
            requestId = prompt.requestId,
            notificationId = NOTIFICATION_ID,
            title = title,
            body = body,
        )
    }
}
