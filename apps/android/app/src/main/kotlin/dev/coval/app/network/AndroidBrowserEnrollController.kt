package dev.coval.app.network

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import dev.coval.app.security.AndroidDeviceInfo
import dev.coval.app.security.AndroidIdentityStore
import dev.coval.core.transport.EdgeAccessAuthFlow
import dev.coval.core.transport.EdgeAccessAuthSession
import dev.coval.core.transport.EdgeBrowserEnrollClient
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

enum class BrowserEnrollPhase {
    IDLE,
    WAITING_CALLBACK,
    COMPLETING,
    SUCCEEDED,
    FAILED,
}

data class BrowserEnrollUiState(
    val phase: BrowserEnrollPhase = BrowserEnrollPhase.IDLE,
    val message: String? = null,
)

/**
 * Coordinates one-click Cloudflare Access PKCE browser enrollment on Android (`coval://edge-enroll`),
 * holding the in-memory [EdgeAccessAuthSession] and automatically completing `POST /v1/auth/enroll/complete`
 * when [BrowserEnrollCallbackActivity] receives the browser redirect (#116).
 */
object AndroidBrowserEnrollController {
    private val lock = Any()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val client = EdgeBrowserEnrollClient()

    private var activeSession: EdgeAccessAuthSession? = null
    private var activeBaseUrl: String? = null
    private var completionJob: Job? = null
    private var sessionEpoch: Long = 0L

    private val _status = MutableStateFlow(BrowserEnrollUiState())
    val status: StateFlow<BrowserEnrollUiState> = _status.asStateFlow()

    fun startSession(baseUrl: String, localDeviceId: String): EdgeAccessAuthSession {
        val cleanBase = baseUrl.trim()
        val session = EdgeAccessAuthFlow.createSession(
            edgeBaseUrl = cleanBase,
            redirectUri = EdgeAccessAuthFlow.ANDROID_APP_LINK_REDIRECT_URI,
            nowMonoMs = SystemClock.elapsedRealtime(),
            deviceId = localDeviceId,
        )
        val previousJob = synchronized(lock) {
            sessionEpoch += 1L
            activeSession = session
            activeBaseUrl = cleanBase
            completionJob.also { completionJob = null }
        }
        previousJob?.cancel()
        _status.value = BrowserEnrollUiState(
            phase = BrowserEnrollPhase.WAITING_CALLBACK,
            message = "已在浏览器打开登录页，完成后将自动返回并绑定本机公钥…",
        )
        return session
    }

    fun cancelPending() {
        val previousJob = synchronized(lock) {
            sessionEpoch += 1L
            activeSession = null
            activeBaseUrl = null
            completionJob.also { completionJob = null }
        }
        previousJob?.cancel()
        _status.value = BrowserEnrollUiState(
            phase = BrowserEnrollPhase.IDLE,
            message = "已取消等待浏览器登录回调。",
        )
    }

    fun clearStatus() {
        _status.value = BrowserEnrollUiState()
    }

    fun handleCallbackIntent(context: Context, intent: Intent?): Boolean {
        val uri = intent?.data ?: return false
        if (!uri.scheme.equals("coval", ignoreCase = true) ||
            !uri.host.equals("edge-enroll", ignoreCase = true)
        ) {
            return false
        }
        val (session, baseUrl) = synchronized(lock) {
            Pair(activeSession, activeBaseUrl).also {
                activeSession = null
                activeBaseUrl = null
            }
        }
        if (session == null || baseUrl.isNullOrBlank()) {
            _status.value = BrowserEnrollUiState(
                phase = BrowserEnrollPhase.FAILED,
                message = "未找到进行中的浏览器登录会话，请在设置页重新点击登录。",
            )
            return true
        }
        val callbackResult = session.validateAndConsumeCallback(
            callbackUri = uri.toString(),
            nowMonoMs = SystemClock.elapsedRealtime(),
        )
        val authCode = callbackResult.authorizationCode
        val verifier = callbackResult.codeVerifier
        if (!callbackResult.isSuccess ||
            authCode.isNullOrBlank() ||
            verifier.isNullOrBlank()
        ) {
            _status.value = BrowserEnrollUiState(
                phase = BrowserEnrollPhase.FAILED,
                message = "登录回调校验失败：${callbackResult.errorCode ?: callbackResult.status.name}",
            )
            return true
        }

        val appCtx = context.applicationContext
        val (runEpoch, previousJob) = synchronized(lock) {
            sessionEpoch += 1L
            val prev = completionJob
            completionJob = null
            Pair(sessionEpoch, prev)
        }
        previousJob?.cancel()
        _status.value = BrowserEnrollUiState(
            phase = BrowserEnrollPhase.COMPLETING,
            message = "已收到浏览器登录回调，正在签名并绑定本机硬件公钥…",
        )
        val job = scope.launch {
            val outcome = try {
                val identity = AndroidIdentityStore.loadOrCreate()
                client.completeEs256(
                    baseUrl = baseUrl,
                    authorizationCode = authCode,
                    codeVerifier = verifier,
                    redirectUri = session.redirectUri,
                    privateKey = identity.privateKey,
                    spkiBytes = identity.spkiBytes,
                    deviceLabel = AndroidDeviceInfo.getDeviceName(),
                )
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                dev.coval.core.transport.EdgeDirectoryEnrollOutcome(
                    statusCode = 0,
                    ok = false,
                    error = e.message ?: "enroll_exception",
                )
            }
            if (!synchronized(lock) { sessionEpoch == runEpoch }) return@launch
            if (outcome.ok) {
                AndroidQuickPairRuntime.markEnrolledAndRefresh(appCtx, baseUrl)
                synchronized(lock) {
                    if (sessionEpoch != runEpoch) return@launch
                    _status.value = BrowserEnrollUiState(
                        phase = BrowserEnrollPhase.SUCCEEDED,
                        message = "设备绑定成功（${outcome.alg ?: "ES256"}），已启用每设备硬件密钥鉴权。",
                    )
                }
            } else {
                synchronized(lock) {
                    if (sessionEpoch != runEpoch) return@launch
                    _status.value = BrowserEnrollUiState(
                        phase = BrowserEnrollPhase.FAILED,
                        message = "设备绑定失败：${outcome.error ?: "状态码 ${outcome.statusCode}"}",
                    )
                }
            }
        }
        val cancelNewJob = synchronized(lock) {
            if (sessionEpoch == runEpoch) {
                completionJob = job
                false
            } else {
                true
            }
        }
        if (cancelNewJob) job.cancel()
        return true
    }
}

/**
 * Invisible callback trampoline activity receiving `coval://edge-enroll?code=...&state=...`
 * from the system browser and returning immediately to the existing Coval task.
 */
class BrowserEnrollCallbackActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        AndroidBrowserEnrollController.handleCallbackIntent(applicationContext, intent)
        finish()
    }
}
