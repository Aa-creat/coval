package dev.coval.app.ime

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.SystemClock
import dev.coval.core.transport.SasAndQrCrypto
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.MessageDigest
import java.security.SecureRandom

data class PendingGboardPairRequest(
    val callerPkg: String,
    val callerCertSha256: String,
    val sas4Digits: String,
    val expiresAtMonoMs: Long,
    internal val pairCallback: IBinder
)

data class GboardBridgeUiState(
    val isPaired: Boolean = false,
    val pairedPackage: String = "",
    val pairedCertFingerprintShort: String = "",
    val isConnected: Boolean = false,
    val isPairingArmed: Boolean = false,
    val pairingExpiresAtMonoMs: Long = 0L,
    val pendingRequest: PendingGboardPairRequest? = null,
    val statusMessage: String = "未配对"
)

/**
 * Live single-signer SHA-256 certificate pinning + zero-self-approval two-tap pairing.
 * Never hardcodes personal certificates; enforces live UID->package->single-signer check on every Binder call.
 */
object CovalGboardBridgeSecurity {
    private const val PREFS_NAME = "coval_gboard_bridge_security"
    private const val KEY_PAIRED_PKG = "paired_gboard_pkg"
    private const val KEY_PAIRED_CERT = "paired_gboard_cert_sha256"
    private const val PAIR_WINDOW_MS = 60_000L

    private val secureRandom = SecureRandom()
    private val lock = Any()

    @Volatile private var pairedPkg: String = ""
    @Volatile private var pairedCertSha256: String = ""
    @Volatile private var pairingArmedUntilMonoMs: Long = 0L
    @Volatile private var pendingPair: PendingGboardPairRequest? = null
    @Volatile private var bridgeConnected: Boolean = false

    private val _uiState = MutableStateFlow(GboardBridgeUiState())
    val uiState: StateFlow<GboardBridgeUiState> = _uiState.asStateFlow()

    fun init(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        synchronized(lock) {
            pairedPkg = prefs.getString(KEY_PAIRED_PKG, "").orEmpty()
            pairedCertSha256 = prefs.getString(KEY_PAIRED_CERT, "").orEmpty()
        }
        publishState()
    }

    fun isPaired(): Boolean = pairedPkg.isNotEmpty() && pairedCertSha256.length == 64

    fun setBridgeConnected(connected: Boolean) {
        bridgeConnected = connected
        publishState()
    }

    fun armPairingWindow(nowMonoMs: Long = SystemClock.elapsedRealtime()) {
        synchronized(lock) {
            pairingArmedUntilMonoMs = nowMonoMs + PAIR_WINDOW_MS
            pendingPair = null
        }
        publishState("已开启 60 秒配对窗口，请在下方输入框拉起 Gboard 并点击「Coval 协同」")
    }

    fun cancelPairingWindow() {
        val prev = synchronized(lock) {
            pairingArmedUntilMonoMs = 0L
            val p = pendingPair
            pendingPair = null
            p
        }
        prev?.let { notifyPairRejected(it.pairCallback, "cancelled") }
        publishState("已取消配对")
    }

    fun verifyPairedCaller(context: Context, callingUid: Int): Boolean {
        val expectedPkg = pairedPkg
        val expectedCert = pairedCertSha256
        if (expectedPkg.isEmpty() || expectedCert.length != 64) return false
        val pm = context.packageManager
        val pkgs = pm.getPackagesForUid(callingUid) ?: return false
        if (!pkgs.contains(expectedPkg)) return false
        val actualCert = getSingleSignerSha256Hex(context, expectedPkg) ?: return false
        return MessageDigest.isEqual(
            expectedCert.toByteArray(Charsets.UTF_8),
            actualCert.toByteArray(Charsets.UTF_8)
        )
    }

    fun handlePairHandshake(
        context: Context,
        callingUid: Int,
        claimedPkg: String,
        clientNonce: ByteArray,
        pairCallback: IBinder,
        nowMonoMs: Long = SystemClock.elapsedRealtime()
    ): Pair<Int, ByteArray> {
        if (clientNonce.size != 16 || claimedPkg.isBlank()) {
            return CovalGboardBridgeContract.STATUS_INVALID_ARGUMENT to ByteArray(0)
        }
        val pm = context.packageManager
        val uidPkgs = pm.getPackagesForUid(callingUid) ?: return CovalGboardBridgeContract.STATUS_DENIED_UNPAIRED to ByteArray(0)
        if (!uidPkgs.contains(claimedPkg)) {
            return CovalGboardBridgeContract.STATUS_DENIED_UNPAIRED to ByteArray(0)
        }
        val callerCert = getSingleSignerSha256Hex(context, claimedPkg)
            ?: return CovalGboardBridgeContract.STATUS_DENIED_UNPAIRED to ByteArray(0)
        val ownCert = getSingleSignerSha256Hex(context, context.packageName)
            ?: return CovalGboardBridgeContract.STATUS_INTERNAL_ERROR to ByteArray(0)

        var supersededCb: IBinder? = null
        val hostNonce: ByteArray
        synchronized(lock) {
            if (nowMonoMs > pairingArmedUntilMonoMs) {
                return CovalGboardBridgeContract.STATUS_DENIED_UNPAIRED to ByteArray(0)
            }
            val existing = pendingPair
            if (existing != null && nowMonoMs <= existing.expiresAtMonoMs && existing.callerPkg != claimedPkg) {
                return CovalGboardBridgeContract.STATUS_DENIED_UNPAIRED to ByteArray(0)
            }
            hostNonce = ByteArray(16).also { secureRandom.nextBytes(it) }
            val sas4 = SasAndQrCrypto.computeGboardBridgeSas4Digits(clientNonce, hostNonce, ownCert)
            supersededCb = existing?.pairCallback
            pendingPair = PendingGboardPairRequest(
                callerPkg = claimedPkg,
                callerCertSha256 = callerCert,
                sas4Digits = sas4,
                expiresAtMonoMs = pairingArmedUntilMonoMs,
                pairCallback = pairCallback
            )
            publishState("请核对 4 位配对验证码并确认")
        }
        supersededCb?.let { notifyPairRejected(it, "superseded") }
        return CovalGboardBridgeContract.STATUS_OK to hostNonce
    }

    fun approvePendingPair(context: Context, nowMonoMs: Long = SystemClock.elapsedRealtime()): Boolean {
        val ownCert = getSingleSignerSha256Hex(context, context.packageName) ?: return false
        val req = synchronized(lock) {
            val current = pendingPair ?: return false
            if (nowMonoMs > current.expiresAtMonoMs) {
                pendingPair = null
                pairingArmedUntilMonoMs = 0L
                publishState("配对窗口已超时")
                return false
            }
            pairedPkg = current.callerPkg
            pairedCertSha256 = current.callerCertSha256
            pendingPair = null
            pairingArmedUntilMonoMs = 0L
            current
        }
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_PAIRED_PKG, req.callerPkg)
            .putString(KEY_PAIRED_CERT, req.callerCertSha256)
            .apply()
        notifyPairApproved(req.pairCallback, context.packageName, ownCert)
        publishState("已配对输入法协同通道")
        return true
    }

    fun rejectPendingPair() {
        val req = synchronized(lock) {
            val current = pendingPair
            pendingPair = null
            pairingArmedUntilMonoMs = 0L
            current
        }
        req?.let { notifyPairRejected(it.pairCallback, "user_rejected") }
        publishState("已拒绝配对请求")
    }

    fun unpair(context: Context) {
        CovalGboardBridgeService.detachCallback()
        synchronized(lock) {
            pairedPkg = ""
            pairedCertSha256 = ""
            pendingPair = null
            pairingArmedUntilMonoMs = 0L
            bridgeConnected = false
        }
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .remove(KEY_PAIRED_PKG)
            .remove(KEY_PAIRED_CERT)
            .apply()
        publishState("已解除配对")
    }

    fun getSingleSignerSha256Hex(context: Context, packageName: String): String? {
        return runCatching {
            val pm = context.packageManager
            val flags = PackageManager.GET_SIGNING_CERTIFICATES
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, flags)
            }
            val signingInfo = info.signingInfo ?: return null
            if (signingInfo.hasMultipleSigners()) return null
            val signers = signingInfo.apkContentsSigners
            if (signers == null || signers.size != 1) return null
            val digest = MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray())
            digest.joinToString("") { "%02x".format(it) }
        }.getOrNull()
    }

    private fun notifyPairApproved(callback: IBinder, covalPkg: String, covalCertSha256: String) {
        val data = Parcel.obtain()
        try {
            data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_PAIR_CALLBACK)
            data.writeString(covalPkg)
            data.writeString(covalCertSha256)
            callback.transact(CovalGboardBridgeContract.PAIR_CB_ON_APPROVED, data, null, IBinder.FLAG_ONEWAY)
        } catch (_: Exception) {
        } finally {
            data.recycle()
        }
    }

    private fun notifyPairRejected(callback: IBinder, reason: String) {
        val data = Parcel.obtain()
        try {
            data.writeInterfaceToken(CovalGboardBridgeContract.DESCRIPTOR_PAIR_CALLBACK)
            data.writeString(reason)
            callback.transact(CovalGboardBridgeContract.PAIR_CB_ON_REJECTED, data, null, IBinder.FLAG_ONEWAY)
        } catch (_: Exception) {
        } finally {
            data.recycle()
        }
    }

    private fun publishState(overrideMessage: String? = null) {
        val now = SystemClock.elapsedRealtime()
        val paired = isPaired()
        val armed = now <= pairingArmedUntilMonoMs
        val pending = pendingPair?.takeIf { now <= it.expiresAtMonoMs }
        val defaultMsg = when {
            pending != null -> "等待核对 4 位验证码"
            armed -> "配对窗口开启中（60 秒）"
            paired && bridgeConnected -> "已配对并在线"
            paired -> "已配对（等待输入法连接）"
            else -> "未配对"
        }
        _uiState.value = GboardBridgeUiState(
            isPaired = paired,
            pairedPackage = pairedPkg,
            pairedCertFingerprintShort = if (pairedCertSha256.length >= 12) pairedCertSha256.take(12).uppercase() else "",
            isConnected = paired && bridgeConnected,
            isPairingArmed = armed,
            pairingExpiresAtMonoMs = pairingArmedUntilMonoMs,
            pendingRequest = pending,
            statusMessage = overrideMessage ?: defaultMsg
        )
    }
}
