package dev.coval.app.network

import android.content.Context
import dev.coval.app.security.AndroidDeviceInfo
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.app.security.AndroidTrustStore
import dev.coval.app.security.TrustedPeer
import dev.coval.app.service.LinkForegroundService
import dev.coval.app.service.UsbHandshakeRunner
import dev.coval.app.ui.EdgeRelayConfigStore
import dev.coval.core.transport.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class AndroidQuickPairUiState(
    val uiModel: QuickPairUiModel? = null,
    val directory: SameAccountDirectorySnapshot? = null,
    val inFlightDeviceIds: Set<String> = emptySet(),
    val activePrompt: QuickPairIncomingPrompt? = null,
    val lastError: String? = null,
    val isRefreshing: Boolean = false,
    val isDeviceEnrolled: Boolean = false,
    val accountEmail: String = "",
    val trustVersion: Long = 0L,
)

/** Android runtime for #116 (Access + ES256 PoP), #173 (same-account Quick Pair), and #133 (PQC probe). */
object AndroidQuickPairRuntime {
    private const val POLL_INTERVAL_MS = 25_000L

    private val started = AtomicBoolean(false)
    private val cacheEpoch = AtomicLong(0L)
    private val inFlightCancellations = ConcurrentHashMap<String, AtomicBoolean>()
    private val promptedRequestIds = ConcurrentHashMap.newKeySet<String>()
    private val pendingPromptQueue = ArrayDeque<QuickPairIncomingPrompt>()
    private val promptQueueLock = Any()
    private val trustSyncLock = Any()

    private val pqcRegistry = PqcRuntimeProviderRegistry()
    private val directoryClient = EdgeAccountDirectoryClient()
    private val quickPairClient = EdgeQuickPairClient()
    private val enrollmentCoordinator = EdgeEnrollmentCoordinator(directoryClient)
    private val directoryService = SameAccountDirectorySyncService(directoryClient, quickPairClient)
    private val keyExchange = pqcRegistry.createQuickPairKeyExchange()
    private val orchestrator = QuickPairOrchestrator(quickPairClient, keyExchange)

    @Volatile
    private var appContext: Context? = null

    private val _state = MutableStateFlow(AndroidQuickPairUiState())
    val state: StateFlow<AndroidQuickPairUiState> = _state.asStateFlow()

    val localDeviceId: String
        get() = runCatching { AndroidIdentityStore.loadOrCreate().deviceId }.getOrDefault("")

    fun start(context: Context) {
        val ctx = context.applicationContext
        appContext = ctx
        LivePeerRegistry.onAppForegrounded = { IncomingQuickPairNotifier.cancel(ctx) }
        AndroidIdentityStore.initialize(ctx)
        syncConfigIntoState(ctx)
        if (!started.compareAndSet(false, true)) return
        Thread({
            runCatching { Thread.sleep(4_000L) }
            while (started.get()) {
                runCatching {
                    val cfg = EdgeRelayConfigStore.load(ctx)
                    if (cfg.isDeviceEnrolled && cfg.baseUrl.isNotBlank() && !LinkForegroundService.isDeepStandby) {
                        refreshNow(ctx)
                    }
                }
                runCatching { Thread.sleep(POLL_INTERVAL_MS) }
            }
        }, "CovalAndroidQuickPairSync").apply {
            isDaemon = true
            start()
        }
    }

    fun syncConfigIntoState(context: Context) {
        val cfg = EdgeRelayConfigStore.load(context.applicationContext)
        _state.update { it.copy(isDeviceEnrolled = cfg.isDeviceEnrolled, accountEmail = cfg.accountEmail) }
    }

    fun createOptionalPopSigner(context: Context): EdgeRequestPopSigner? {
        val cfg = EdgeRelayConfigStore.load(context.applicationContext)
        if (!cfg.isDeviceEnrolled || cfg.baseUrl.isBlank()) return null
        val identity = runCatching { AndroidIdentityStore.loadOrCreate() }.getOrNull() ?: return null
        return enrollmentCoordinator.createEs256PopSigner(identity.privateKey, identity.spkiBytes)
    }

    fun cancelInFlightQuickPair(deviceId: String) {
        val norm = deviceId.trim().lowercase(Locale.ROOT)
        inFlightCancellations[norm]?.set(true)
    }

    fun releasePromptedRequest(requestId: String) {
        if (requestId.isBlank()) return
        promptedRequestIds.remove(requestId)
        advancePromptQueue(dismissedRequestId = requestId)
    }

    fun resetCachedState(context: Context? = null) {
        cacheEpoch.incrementAndGet()
        inFlightCancellations.values.forEach { it.set(true) }
        inFlightCancellations.clear()
        promptedRequestIds.clear()
        synchronized(promptQueueLock) { pendingPromptQueue.clear() }
        (context ?: appContext)?.let { IncomingQuickPairNotifier.cancel(it) }
        val cfg = (context ?: appContext)?.let { EdgeRelayConfigStore.load(it.applicationContext) }
        _state.update {
            AndroidQuickPairUiState(
                isDeviceEnrolled = cfg?.isDeviceEnrolled == true,
                accountEmail = cfg?.accountEmail.orEmpty(),
                trustVersion = it.trustVersion + 1L,
            )
        }
    }

    fun markEnrolledAndRefresh(context: Context, baseUrl: String) {
        val ctx = context.applicationContext
        val current = EdgeRelayConfigStore.load(ctx)
        EdgeRelayConfigStore.save(ctx, current.copy(baseUrl = baseUrl.trim(), isDeviceEnrolled = true))
        _state.update { it.copy(isDeviceEnrolled = true, lastError = null) }
        refreshNow(ctx)
    }

    fun enrollWithAccessJwt(
        context: Context,
        baseUrl: String,
        transientAccessJwt: String,
    ): EdgeDirectoryEnrollOutcome {
        val ctx = context.applicationContext
        val identity = AndroidIdentityStore.loadOrCreate()
        val outcome = enrollmentCoordinator.enrollEs256(
            baseUrl = baseUrl.trim(),
            transientAccessJwt = transientAccessJwt.trim(),
            privateKey = identity.privateKey,
            spkiBytes = identity.spkiBytes,
            deviceLabel = AndroidDeviceInfo.getDeviceName(),
        )
        if (!outcome.ok) {
            _state.update { it.copy(lastError = outcome.error ?: "http_${outcome.statusCode}") }
            return outcome
        }
        val current = EdgeRelayConfigStore.load(ctx)
        EdgeRelayConfigStore.save(
            ctx,
            current.copy(
                baseUrl = baseUrl.trim(),
                isDeviceEnrolled = true,
            ),
        )
        syncConfigIntoState(ctx)
        refreshNow(ctx)
        return outcome
    }

    fun refreshNow(context: Context): QuickPairSessionRefreshResult? {
        val ctx = context.applicationContext
        val epochAtStart = cacheEpoch.get()
        val cfg = EdgeRelayConfigStore.load(ctx)
        if (cfg.baseUrl.isBlank()) {
            resetCachedState(ctx)
            return null
        }
        _state.update { it.copy(isRefreshing = true) }
        return try {
            val identity = AndroidIdentityStore.loadOrCreate()
            val bridged = buildBridgedSession(ctx)
            val result = bridged.session.refresh(
                baseUrl = cfg.baseUrl.trim(),
                localDeviceId = identity.deviceId,
                privateKey = identity.privateKey,
                spkiBytes = identity.spkiBytes,
            )
            if (cacheEpoch.get() != epochAtStart) {
                _state.update { it.copy(isRefreshing = false) }
                return null
            }
            val uiModel = result.consentSnapshot?.let { QuickPairUiPresenter.project(it) }
            val pending = result.pending
            val error = when {
                !result.directory.ok -> result.directory.error ?: "http_${result.directory.statusCode}"
                pending != null && !pending.ok -> pending.error ?: "http_${pending.statusCode}"
                else -> null
            }

            val subject = result.directory.subject.orEmpty()
            val latestCfg = EdgeRelayConfigStore.load(ctx)
            val sameServer = cacheEpoch.get() == epochAtStart &&
                latestCfg.baseUrl.trim().equals(cfg.baseUrl.trim(), ignoreCase = true)
            if (sameServer && result.directory.ok && subject.isNotBlank()) {
                if (latestCfg.accountEmail != subject || !latestCfg.isDeviceEnrolled) {
                    runCatching { EdgeRelayConfigStore.save(ctx, latestCfg.copy(accountEmail = subject, isDeviceEnrolled = true)) }
                }
            } else if (sameServer && latestCfg.isDeviceEnrolled && ((result.directory.statusCode == 401 && result.directory.error == "device_not_enrolled") || (result.directory.statusCode == 403 && result.directory.error == "device_revoked"))) {
                runCatching { EdgeRelayConfigStore.save(ctx, latestCfg.copy(isDeviceEnrolled = false)) }
            }

            result.consentSnapshot?.incomingPrompts?.forEach { prompt ->
                if (promptedRequestIds.add(prompt.requestId)) {
                    synchronized(promptQueueLock) { pendingPromptQueue.addLast(prompt) }
                }
            }
            val currentPrompt = pickOrAdvancePrompt()
            if (currentPrompt != null) IncomingQuickPairNotifier.notifyIfBackground(ctx, currentPrompt) else IncomingQuickPairNotifier.cancel(ctx)
            val updatedCfg = EdgeRelayConfigStore.load(ctx)
            val bumpTrust = bridged.trustChanged.get()
            _state.update { cur ->
                cur.copy(
                    uiModel = uiModel,
                    directory = result.directory,
                    activePrompt = currentPrompt,
                    lastError = error,
                    isRefreshing = false,
                    isDeviceEnrolled = updatedCfg.isDeviceEnrolled,
                    accountEmail = updatedCfg.accountEmail,
                    trustVersion = if (bumpTrust) cur.trustVersion + 1L else cur.trustVersion,
                )
            }
            result
        } catch (ex: Exception) {
            if (cacheEpoch.get() != epochAtStart) {
                _state.update { it.copy(isRefreshing = false) }
            } else {
                _state.update { it.copy(isRefreshing = false, lastError = ex.message ?: ex.javaClass.simpleName) }
            }
            null
        }
    }

    fun initiateQuickPair(context: Context, card: QuickPairDeviceCardModel): QuickPairOrchestrationResult {
        val ctx = context.applicationContext
        val cfg = EdgeRelayConfigStore.load(ctx)
        require(cfg.baseUrl.isNotBlank()) { "尚未配置自托管服务地址" }
        val normTarget = card.deviceId.trim().lowercase(Locale.ROOT)
        val cancelFlag = AtomicBoolean(false)
        if (inFlightCancellations.putIfAbsent(normTarget, cancelFlag) != null) {
            throw IllegalStateException("该设备的快捷配对正在等待中")
        }
        publishInFlightIds()
        return try {
            val identity = AndroidIdentityStore.loadOrCreate()
            val session = buildBridgedSession(ctx).session
            val localPqc = pqcRegistry.probeSupport().mlKem768Supported
            val peerRecord = _state.value.directory?.reconciliation?.devices
                ?.firstOrNull { it.deviceId.equals(normTarget, ignoreCase = true) }
            val peerAlgs = if (peerRecord != null && peerRecord.alg.startsWith("ML-DSA", ignoreCase = true)) {
                listOf(QuickPairKeyDerivation.ALG_X25519_ML_KEM_768, QuickPairKeyDerivation.ALG_X25519)
            } else {
                listOf(QuickPairKeyDerivation.ALG_X25519)
            }
            val result = session.initiateQuickPair(
                baseUrl = cfg.baseUrl.trim(),
                localDeviceId = identity.deviceId,
                privateKey = identity.privateKey,
                spkiBytes = identity.spkiBytes,
                targetDeviceId = normTarget,
                targetDisplayName = card.displayName,
                localSupportsPqc = localPqc,
                peerSupportedAlgs = peerAlgs,
                callerLabel = AndroidDeviceInfo.getDeviceName(),
                allowRePairPreviouslyRevoked = card.isLocallyRevoked,
                isCancelled = { cancelFlag.get() },
            )
            if (result.state == QuickPairOrchestrationState.ACCEPTED) {
                WanAutoDialCoordinator.tryStartWanOfferAsync(ctx, normTarget)
                refreshNow(ctx)
            }
            result
        } finally {
            inFlightCancellations.remove(normTarget)
            publishInFlightIds()
        }
    }

    fun approveIncoming(context: Context, prompt: QuickPairIncomingPrompt): QuickPairOrchestrationResult {
        val ctx = context.applicationContext
        val cfg = EdgeRelayConfigStore.load(ctx)
        require(cfg.baseUrl.isNotBlank()) { "尚未配置自托管服务地址" }
        val identity = AndroidIdentityStore.loadOrCreate()
        val session = buildBridgedSession(ctx).session
        val localPqc = pqcRegistry.probeSupport().mlKem768Supported
        val result = session.approveIncoming(
            baseUrl = cfg.baseUrl.trim(),
            localDeviceId = identity.deviceId,
            privateKey = identity.privateKey,
            spkiBytes = identity.spkiBytes,
            prompt = prompt,
            allowRePairPreviouslyRevoked = prompt.requiresRePairConfirmation,
            localSupportsPqc = localPqc,
        )
        IncomingQuickPairNotifier.cancel(ctx); advancePromptQueue(dismissedRequestId = prompt.requestId)
        if (result.state == QuickPairOrchestrationState.ACCEPTED) {
            WanAutoDialCoordinator.tryStartWanOfferAsync(ctx, prompt.callerDeviceId)
            refreshNow(ctx)
        }
        return result
    }

    fun rejectIncoming(context: Context, requestId: String): Boolean {
        val ctx = context.applicationContext
        val cfg = EdgeRelayConfigStore.load(ctx)
        IncomingQuickPairNotifier.cancel(ctx); advancePromptQueue(dismissedRequestId = requestId)
        if (cfg.baseUrl.isBlank()) return false
        val identity = AndroidIdentityStore.loadOrCreate()
        val session = buildBridgedSession(ctx).session
        val ok = runCatching {
            session.rejectIncoming(cfg.baseUrl.trim(), identity.privateKey, identity.spkiBytes, requestId).ok
        }.getOrDefault(false)
        refreshNow(ctx)
        return ok
    }

    fun revokeDeviceFromAccount(
        context: Context,
        targetDeviceId: String,
        displayName: String,
        reason: String = "user_removed_from_account",
    ): EdgeRevokeOutcome {
        val ctx = context.applicationContext
        val cfg = EdgeRelayConfigStore.load(ctx)
        require(cfg.baseUrl.isNotBlank()) { "尚未配置自托管服务地址" }
        val identity = AndroidIdentityStore.loadOrCreate()
        val bridge = buildBridgedSession(ctx).bridge
        val outcome = bridge.revokeDeviceAndPersistTrust(
            baseUrl = cfg.baseUrl.trim(),
            privateKey = identity.privateKey,
            spkiBytes = identity.spkiBytes,
            targetDeviceId = targetDeviceId,
            reason = reason,
        )
        val isSelf = targetDeviceId.equals(identity.deviceId, ignoreCase = true)
        if (outcome.ok) {
            if (isSelf) {
                val latest = EdgeRelayConfigStore.load(ctx)
                EdgeRelayConfigStore.save(ctx, latest.copy(accountEmail = "", isDeviceEnrolled = false))
                resetCachedState(ctx)
            } else {
                UsbHandshakeRunner.unpairPeer(targetDeviceId)
                refreshNow(ctx)
            }
        } else if (isSelf && outcome.statusCode in setOf(401, 403, 404)) {
            val latest = EdgeRelayConfigStore.load(ctx)
            EdgeRelayConfigStore.save(ctx, latest.copy(accountEmail = "", isDeviceEnrolled = false))
            resetCachedState(ctx)
        }
        return outcome
    }

    private data class BridgedSession(
        val bridge: QuickPairTrustStoreBridge,
        val session: QuickPairConsentSession,
        val trustChanged: AtomicBoolean,
    )

    private fun buildBridgedSession(context: Context): BridgedSession {
        val store = QuickPairTrustStore()
        val baselineTrusted = mutableMapOf<String, Pair<String, String>>()
        val baselineRevoked = mutableSetOf<String>()
        val trustChanged = AtomicBoolean(false)
        synchronized(trustSyncLock) {
            AndroidTrustStore.loadAll(context).forEach { peer ->
                val normId = peer.deviceId.trim().lowercase(Locale.ROOT)
                if (normId.isNotBlank() && !AndroidTrustStore.isRevoked(context, normId)) {
                    val secret = peer.pairSecretHex.takeIf { it.length == 64 }
                    runCatching {
                        store.trust(normId, peer.deviceName, System.nanoTime() / 1_000_000L, secret)
                        baselineTrusted[normId] = peer.deviceName to secret.orEmpty()
                    }
                }
            }
            AndroidTrustStore.loadRevoked(context).forEach { revokedId ->
                val normId = revokedId.trim().lowercase(Locale.ROOT)
                if (normId.isNotBlank()) {
                    runCatching { store.revoke(normId); baselineRevoked.add(normId) }
                }
            }
        }
        val persistence = object : QuickPairTrustStorePersistence {
            override fun saveRevoked(serializedRevoked: String) {
                synchronized(trustSyncLock) {
                    val target = QuickPairTrustStoreCodec.deserializeRevoked(serializedRevoked)
                        .map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotBlank() }.toSet()
                    (target - baselineRevoked).forEach { AndroidTrustStore.revoke(context, it); trustChanged.set(true) }
                    (baselineRevoked - target).forEach { AndroidTrustStore.clearRevoked(context, it); trustChanged.set(true) }
                    baselineRevoked.clear()
                    baselineRevoked.addAll(target)
                }
            }

            override fun saveTrusted(serializedTrusted: String) {
                synchronized(trustSyncLock) {
                    val targetList = QuickPairTrustStoreCodec.deserializeTrusted(serializedTrusted, System.nanoTime() / 1_000_000L)
                    val targetMap = targetList.associateBy { it.deviceId.trim().lowercase(Locale.ROOT) }
                    (baselineTrusted.keys - targetMap.keys).forEach { AndroidTrustStore.remove(context, it); trustChanged.set(true) }
                    val existingById = AndroidTrustStore.loadAll(context).associateBy { it.deviceId.trim().lowercase(Locale.ROOT) }
                    targetMap.forEach { (normId, rec) ->
                        val nextPair = rec.displayName to rec.pairSecretHex.orEmpty()
                        if (baselineTrusted[normId] != nextPair) {
                            val existing = existingById[normId]
                            if (AndroidTrustStore.isRevoked(context, normId)) AndroidTrustStore.clearRevoked(context, normId)
                            AndroidTrustStore.saveOrUpdate(
                                context,
                                TrustedPeer(
                                    deviceId = normId,
                                    deviceName = rec.displayName.ifBlank { existing?.deviceName ?: "跨网设备" },
                                    platform = existing?.platform ?: "windows",
                                    lastHostAddress = existing?.lastHostAddress ?: "",
                                    controlPort = existing?.controlPort ?: 47820,
                                    pairSecretHex = rec.pairSecretHex.orEmpty().ifBlank { existing?.pairSecretHex.orEmpty() },
                                ),
                            )
                            trustChanged.set(true)
                        }
                    }
                    baselineTrusted.clear()
                    targetMap.forEach { (id, rec) -> baselineTrusted[id] = rec.displayName to rec.pairSecretHex.orEmpty() }
                }
            }
        }
        val bridge = QuickPairTrustStoreBridge(directoryService, store, persistence)
        return BridgedSession(bridge, QuickPairConsentSession(directoryService, bridge, store, orchestrator), trustChanged)
    }

    private fun pickOrAdvancePrompt(): QuickPairIncomingPrompt? = synchronized(promptQueueLock) {
        _state.value.activePrompt ?: pendingPromptQueue.removeFirstOrNull()
    }

    private fun advancePromptQueue(dismissedRequestId: String) {
        val next = synchronized(promptQueueLock) {
            if (_state.value.activePrompt?.requestId == dismissedRequestId) pendingPromptQueue.removeFirstOrNull()
            else _state.value.activePrompt
        }
        _state.update { it.copy(activePrompt = next) }
    }

    private fun publishInFlightIds() {
        _state.update { it.copy(inFlightDeviceIds = inFlightCancellations.keys.toSet()) }
    }
}
