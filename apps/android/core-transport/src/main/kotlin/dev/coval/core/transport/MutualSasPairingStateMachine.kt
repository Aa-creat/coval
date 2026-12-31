package dev.coval.core.transport

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

enum class MutualSasState {
    IDLE,
    AWAITING_MUTUAL_CONFIRM,
    PAIRED,
    REVOKED,
}

data class SasRevocationNotice(
    val localDeviceId: String,
    val remoteDeviceId: String,
    val reason: String,
    val initiatedByLocal: Boolean,
    val revokedAtMs: Long,
)

sealed interface SasConfirmResult {
    data object Ok : SasConfirmResult
    data class Err(val code: String) : SasConfirmResult
}

class MutualSasPairingStateMachine {
    private var expectedSasCode: String? = null
    private var localDeviceId: String? = null
    private var remoteDeviceId: String? = null
    private var expiresAtMs: Long = 0L

    var state: MutualSasState = MutualSasState.IDLE
        private set
    var localConfirmed: Boolean = false
        private set
    var remoteConfirmed: Boolean = false
        private set
    var lastRevocation: SasRevocationNotice? = null
        private set

    fun beginPairing(
        pairSecret: ByteArray,
        localDeviceId: String,
        remoteDeviceId: String,
        sessionNonce: String,
        nowMs: Long,
        timeoutMs: Long = DEFAULT_PAIRING_TIMEOUT_MS,
    ): String {
        check(state != MutualSasState.REVOKED) { "Cannot start pairing on a revoked state machine." }
        require(nowMs > 0L && timeoutMs > 0L) { "nowMs and timeoutMs must be positive." }

        val sas = deriveSixDigitSas(pairSecret, localDeviceId, remoteDeviceId, sessionNonce)
        expectedSasCode = sas
        this.localDeviceId = localDeviceId.trim()
        this.remoteDeviceId = remoteDeviceId.trim()
        expiresAtMs = nowMs + timeoutMs
        localConfirmed = false
        remoteConfirmed = false
        state = MutualSasState.AWAITING_MUTUAL_CONFIRM
        return sas
    }

    fun confirmLocal(userEnteredSas: String, nowMs: Long): SasConfirmResult =
        confirmSide(isLocal = true, providedSas = userEnteredSas, nowMs = nowMs)

    fun confirmRemote(peerReportedSas: String, nowMs: Long): SasConfirmResult =
        confirmSide(isLocal = false, providedSas = peerReportedSas, nowMs = nowMs)

    fun revoke(reason: String, initiatedByLocal: Boolean, nowMs: Long): SasRevocationNotice {
        require(nowMs > 0L) { "nowMs must be positive." }
        val cleanReason = reason.trim().ifEmpty { "unpaired" }
        val notice = SasRevocationNotice(
            localDeviceId = localDeviceId.orEmpty(),
            remoteDeviceId = remoteDeviceId.orEmpty(),
            reason = cleanReason,
            initiatedByLocal = initiatedByLocal,
            revokedAtMs = nowMs,
        )
        expectedSasCode = null
        localConfirmed = false
        remoteConfirmed = false
        expiresAtMs = 0L
        state = MutualSasState.REVOKED
        lastRevocation = notice
        return notice
    }

    private fun confirmSide(isLocal: Boolean, providedSas: String, nowMs: Long): SasConfirmResult {
        if (state == MutualSasState.REVOKED) return SasConfirmResult.Err("pairing_revoked")
        if (state == MutualSasState.PAIRED) return SasConfirmResult.Ok
        val expected = expectedSasCode
        if (state != MutualSasState.AWAITING_MUTUAL_CONFIRM || expected == null) {
            return SasConfirmResult.Err("pairing_not_started")
        }

        if (nowMs > expiresAtMs) {
            expectedSasCode = null
            localConfirmed = false
            remoteConfirmed = false
            state = MutualSasState.IDLE
            return SasConfirmResult.Err("pairing_expired")
        }

        if (!constantTimeEqualsSas(expected, providedSas)) {
            return SasConfirmResult.Err("sas_mismatch")
        }

        if (isLocal) localConfirmed = true else remoteConfirmed = true

        if (localConfirmed && remoteConfirmed) {
            state = MutualSasState.PAIRED
            expectedSasCode = null
        }
        return SasConfirmResult.Ok
    }

    companion object {
        const val SAS_DOMAIN_PREFIX = "coval-sas-v5"
        const val DEFAULT_PAIRING_TIMEOUT_MS = 120_000L
        const val MIN_PAIR_SECRET_BYTES = 32

        fun deriveSixDigitSas(
            pairSecret: ByteArray,
            deviceIdA: String,
            deviceIdB: String,
            sessionNonce: String,
        ): String {
            require(pairSecret.size >= MIN_PAIR_SECRET_BYTES) {
                "pairSecret must be at least $MIN_PAIR_SECRET_BYTES bytes."
            }
            val id1 = deviceIdA.trim()
            val id2 = deviceIdB.trim()
            val nonce = sessionNonce.trim()
            require(id1.isNotEmpty() && id2.isNotEmpty()) { "Device IDs must be non-empty." }
            require(nonce.isNotEmpty()) { "sessionNonce must be non-empty." }

            val (first, second) = if (id1 <= id2) id1 to id2 else id2 to id1
            val transcript = "$SAS_DOMAIN_PREFIX|$first|$second|$nonce"

            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(pairSecret, "HmacSHA256"))
            val digest = mac.doFinal(transcript.toByteArray(Charsets.UTF_8))

            val value =
                ((digest[0].toInt() and 0x7F) shl 24) or
                    ((digest[1].toInt() and 0xFF) shl 16) or
                    ((digest[2].toInt() and 0xFF) shl 8) or
                    (digest[3].toInt() and 0xFF)
            val code = value % 1_000_000
            return code.toString().padStart(6, '0')
        }

        fun constantTimeEqualsSas(a: String?, b: String?): Boolean {
            if (a == null || b == null || a.length != 6 || b.length != 6) return false
            val ba = a.toByteArray(Charsets.US_ASCII)
            val bb = b.toByteArray(Charsets.US_ASCII)
            if (ba.size != 6 || bb.size != 6) return false
            return MessageDigest.isEqual(ba, bb)
        }
    }
}
