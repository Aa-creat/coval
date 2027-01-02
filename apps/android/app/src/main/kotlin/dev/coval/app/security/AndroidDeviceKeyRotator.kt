package dev.coval.app.security

import android.content.Context
import dev.coval.app.network.AndroidQuickPairRuntime
import dev.coval.app.ui.EdgeRelayConfigStore
import dev.coval.core.transport.EdgeAccountDirectoryClient
import dev.coval.core.transport.EdgeDeviceKeyRotationOrchestrator
import dev.coval.core.transport.EdgeRotateDeviceOutcome
import dev.coval.core.transport.IdentityKeyProvider

/**
 * App-layer coordinator executing two-phase AndroidKeyStore key rotation against
 * Coval Edge POST /v1/devices/rotate and refreshing the same-account directory (#133, #116).
 */
object AndroidDeviceKeyRotator {
    private val orchestrator = EdgeDeviceKeyRotationOrchestrator(EdgeAccountDirectoryClient())

    fun rotateLocalDeviceKey(
        context: Context,
        reason: String = "user_requested_rotation",
    ): EdgeRotateDeviceOutcome {
        val ctx = context.applicationContext
        AndroidIdentityStore.initialize(ctx)
        val cfg = EdgeRelayConfigStore.load(ctx)
        require(cfg.isDeviceEnrolled && cfg.baseUrl.isNotBlank()) {
            "请先配置服务地址并完成本机设备注册后再轮换密钥"
        }

        val current = AndroidIdentityStore.loadOrCreate()
        var staged: StagedAndroidIdentity? = null
        val outcome = orchestrator.rotateEs256(
            baseUrl = cfg.baseUrl.trim(),
            oldPrivateKey = current.privateKey,
            oldSpkiBytes = current.spkiBytes,
            stageNewKey = {
                val candidate = AndroidIdentityStore.stageCandidateIdentity()
                staged = candidate
                candidate.identity.privateKey to candidate.identity.spkiBytes
            },
            commitStagedKey = {
                val candidate = requireNotNull(staged) { "No staged AndroidKeyStore identity to commit." }
                AndroidIdentityStore.commitStagedIdentity(ctx, candidate)
            },
            rollbackStagedKey = {
                staged?.let { AndroidIdentityStore.rollbackStagedIdentity(it) }
                staged = null
            },
            label = AndroidDeviceInfo.getDeviceName(),
            reason = reason,
            onPeerRotationSigned = { payload ->
                AndroidIdentityRotationRuntime.broadcastLocalRotation(payload)
            },
        )

        if (outcome.ok) {
            AndroidQuickPairRuntime.resetCachedState(ctx)
            AndroidQuickPairRuntime.refreshNow(ctx)
        }
        return outcome
    }

    /**
     * Algorithm-agile two-phase device key rotation supporting ES256, ML-DSA-65, and ML-DSA-87
     * via [EdgeDeviceKeyRotationOrchestrator.rotate] (#133, #116).
     */
    fun rotateWithProvider(
        context: Context,
        oldKey: IdentityKeyProvider,
        stageNewKey: () -> IdentityKeyProvider,
        commitStagedKey: () -> Unit,
        rollbackStagedKey: () -> Unit,
        reason: String = "user_requested_rotation",
    ): EdgeRotateDeviceOutcome {
        val ctx = context.applicationContext
        val cfg = EdgeRelayConfigStore.load(ctx)
        require(cfg.isDeviceEnrolled && cfg.baseUrl.isNotBlank()) {
            "请先配置服务地址并完成本机设备注册后再轮换密钥"
        }
        val outcome = orchestrator.rotate(
            baseUrl = cfg.baseUrl.trim(),
            oldKey = oldKey,
            stageNewKey = stageNewKey,
            commitStagedKey = commitStagedKey,
            rollbackStagedKey = rollbackStagedKey,
            label = AndroidDeviceInfo.getDeviceName(),
            reason = reason,
            onPeerRotationSigned = { payload ->
                AndroidIdentityRotationRuntime.broadcastLocalRotation(payload)
            },
        )
        if (outcome.ok) {
            AndroidQuickPairRuntime.resetCachedState(ctx)
            AndroidQuickPairRuntime.refreshNow(ctx)
        }
        return outcome
    }
}
