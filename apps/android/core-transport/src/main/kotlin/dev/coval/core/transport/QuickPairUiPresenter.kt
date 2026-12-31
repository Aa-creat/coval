package dev.coval.core.transport

import java.util.Locale

enum class QuickPairDeviceAction {
    UNPAIR,
    INITIATE_QUICK_PAIR,
    RE_PAIR_AFTER_UNPAIR,
    NONE,
}

data class QuickPairDeviceCardModel(
    val deviceId: String,
    val displayName: String,
    val shortFingerprint: String,
    val statusBadge: String,
    val primaryAction: QuickPairDeviceAction,
    val primaryActionLabel: String?,
    val isLocallyRevoked: Boolean,
    val isRemotelyRevoked: Boolean,
)

data class QuickPairConsentDialogModel(
    val requestId: String,
    val callerDeviceId: String,
    val callerDisplayName: String,
    val shortFingerprint: String,
    val title: String,
    val subtitle: String,
    val securityBadge: String,
    val confirmLabel: String,
    val rejectLabel: String,
    val remainingSeconds: Long,
    val requiresRePairConfirmation: Boolean,
    val isHybridPqc: Boolean,
)

data class QuickPairUiModel(
    val pairedCards: List<QuickPairDeviceCardModel>,
    val candidateCards: List<QuickPairDeviceCardModel>,
    val revokedCards: List<QuickPairDeviceCardModel>,
    val activePrompt: QuickPairConsentDialogModel?,
    val pendingPromptCount: Int,
)

/**
 * Pure, reflection-free presenter projecting [QuickPairConsentSnapshot] into flat UI-ready card
 * and single-step consent dialog models for Issue #173, symmetric with Windows
 * `QuickPairUiPresenter.cs`.
 */
object QuickPairUiPresenter {
    const val BADGE_PAIRED = "已配对"
    const val BADGE_UNPAIRED = "未配对（同账号）"
    const val BADGE_UNPAIRED_LOCAL_REVOKED = "已取消配对（可异地重配）"
    const val BADGE_REVOKED_REMOTE = "已在账号中吊销"

    const val ACTION_UNPAIR = "取消配对"
    const val ACTION_QUICK_PAIR = "发起快捷配对"
    const val ACTION_RE_PAIR = "重新配对"

    const val DIALOG_CONFIRM = "同意"
    const val DIALOG_CONFIRM_RE_PAIR = "重新配对并同意"
    const val DIALOG_REJECT = "拒绝"

    const val SECURITY_BADGE_HYBRID_PQC = "抗量子混合加密（X25519 + ML-KEM-768）"
    const val SECURITY_BADGE_CLASSICAL = "X25519 端到端协商"

    fun formatShortFingerprint(deviceId: String): String {
        val cleaned = deviceId.trim().filter { it.isLetterOrDigit() }.uppercase(Locale.ROOT)
        if (cleaned.isEmpty()) return ""
        val prefix = if (cleaned.length >= 8) cleaned.substring(0, 8) else cleaned
        return if (prefix.length > 4) "${prefix.substring(0, 4)}-${prefix.substring(4)}" else prefix
    }

    fun project(snapshot: QuickPairConsentSnapshot): QuickPairUiModel {
        val pairedCards = snapshot.pairedDevices.map { toDeviceCard(it) }
        val candidateCards = snapshot.quickPairCandidates.map { toDeviceCard(it) }
        val revokedCards = snapshot.revokedDevices.map { toDeviceCard(it) }
        val activePrompt = snapshot.incomingPrompts.firstOrNull()?.let { toDialogModel(it) }
        return QuickPairUiModel(
            pairedCards = pairedCards,
            candidateCards = candidateCards,
            revokedCards = revokedCards,
            activePrompt = activePrompt,
            pendingPromptCount = snapshot.incomingPrompts.size,
        )
    }

    fun toDeviceCard(entry: QuickPairDirectoryEntry): QuickPairDeviceCardModel {
        val isRemotelyRevoked = entry.state == AccountDeviceTrustState.REVOKED_REMOTE
        val statusBadge: String
        val primaryAction: QuickPairDeviceAction
        val primaryActionLabel: String?

        when {
            isRemotelyRevoked -> {
                statusBadge = BADGE_REVOKED_REMOTE
                primaryAction = QuickPairDeviceAction.NONE
                primaryActionLabel = null
            }
            entry.state == AccountDeviceTrustState.PAIRED && !entry.isLocallyRevoked -> {
                statusBadge = BADGE_PAIRED
                primaryAction = QuickPairDeviceAction.UNPAIR
                primaryActionLabel = ACTION_UNPAIR
            }
            entry.canInitiateQuickPair && (entry.requiresRePairConfirmation || entry.isLocallyRevoked) -> {
                statusBadge = BADGE_UNPAIRED_LOCAL_REVOKED
                primaryAction = QuickPairDeviceAction.RE_PAIR_AFTER_UNPAIR
                primaryActionLabel = ACTION_RE_PAIR
            }
            entry.canInitiateQuickPair -> {
                statusBadge = BADGE_UNPAIRED
                primaryAction = QuickPairDeviceAction.INITIATE_QUICK_PAIR
                primaryActionLabel = ACTION_QUICK_PAIR
            }
            else -> {
                statusBadge = if (entry.isLocallyRevoked) BADGE_UNPAIRED_LOCAL_REVOKED else BADGE_UNPAIRED
                primaryAction = QuickPairDeviceAction.NONE
                primaryActionLabel = null
            }
        }

        return QuickPairDeviceCardModel(
            deviceId = entry.deviceId,
            displayName = entry.displayName,
            shortFingerprint = formatShortFingerprint(entry.deviceId),
            statusBadge = statusBadge,
            primaryAction = primaryAction,
            primaryActionLabel = primaryActionLabel,
            isLocallyRevoked = entry.isLocallyRevoked,
            isRemotelyRevoked = isRemotelyRevoked,
        )
    }

    fun toDialogModel(prompt: QuickPairIncomingPrompt): QuickPairConsentDialogModel {
        val fingerprint = formatShortFingerprint(prompt.callerDeviceId)
        val remainingSec = if (prompt.remainingMs <= 0L) {
            0L
        } else {
            val secs = prompt.remainingMs / 1000L
            if (prompt.remainingMs % 1000L > 0L) secs + 1L else secs
        }
        val title = "${prompt.callerDisplayName}（同账号）请求配对"
        val subtitle = if (prompt.requiresRePairConfirmation) {
            "该设备此前已在本机取消配对，同意后将协商全新密钥并恢复信任（设备指纹：$fingerprint）"
        } else {
            "同账号设备跨网快捷配对，同意后将端到端协商全新密钥（设备指纹：$fingerprint）"
        }
        return QuickPairConsentDialogModel(
            requestId = prompt.requestId,
            callerDeviceId = prompt.callerDeviceId,
            callerDisplayName = prompt.callerDisplayName,
            shortFingerprint = fingerprint,
            title = title,
            subtitle = subtitle,
            securityBadge = if (prompt.isHybridPqc) SECURITY_BADGE_HYBRID_PQC else SECURITY_BADGE_CLASSICAL,
            confirmLabel = if (prompt.requiresRePairConfirmation) DIALOG_CONFIRM_RE_PAIR else DIALOG_CONFIRM,
            rejectLabel = DIALOG_REJECT,
            remainingSeconds = remainingSec,
            requiresRePairConfirmation = prompt.requiresRePairConfirmation,
            isHybridPqc = prompt.isHybridPqc,
        )
    }
}
