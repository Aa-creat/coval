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
    private var startedAtMs: Long = 0L
    private var expiresAtMs: Long = 0L
    private var failedAttempts: Int = 0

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
        check(state == MutualSasState.IDLE) { "Cannot start pairing from state $state." }
        require(nowMs > 0L && timeoutMs > 0L && timeoutMs <= Long.MAX_VALUE - nowMs) {
            "nowMs and timeoutMs must be positive without overflow."
        }

        val sas = deriveSixDigitSas(pairSecret, localDeviceId, remoteDeviceId, sessionNonce)
        expectedSasCode = sas
        this.localDeviceId = localDeviceId.trim()
        this.remoteDeviceId = remoteDeviceId.trim()
        startedAtMs = nowMs
        expiresAtMs = nowMs + timeoutMs
        failedAttempts = 0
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
        val existing = lastRevocation
        if (state == MutualSasState.REVOKED && existing != null) {
            return existing
        }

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
        failedAttempts = 0
        startedAtMs = 0L
        expiresAtMs = 0L
        state = MutualSasState.REVOKED
        lastRevocation = notice
        return notice
    }

    private fun confirmSide(isLocal: Boolean, providedSas: String, nowMs: Long): SasConfirmResult {
        if (state == MutualSasState.REVOKED) return SasConfirmResult.Err("pairing_revoked")
        if (state == MutualSasState.PAIRED) return SasConfirmResult.Err("already_paired")
        val expected = expectedSasCode
        if (state != MutualSasState.AWAITING_MUTUAL_CONFIRM || expected == null) {
            return SasConfirmResult.Err("pairing_not_started")
        }

        if (nowMs <= 0L || nowMs < startedAtMs) {
            return SasConfirmResult.Err("invalid_timestamp")
        }

        if (nowMs > expiresAtMs) {
            resetToIdle()
            return SasConfirmResult.Err("pairing_expired")
        }

        if (!constantTimeEqualsSas(expected, providedSas)) {
            failedAttempts++
            if (failedAttempts >= MAX_FAILED_ATTEMPTS) {
                resetToIdle()
                return SasConfirmResult.Err("sas_attempts_exceeded")
            }
            return SasConfirmResult.Err("sas_mismatch")
        }

        if (isLocal) localConfirmed = true else remoteConfirmed = true

        if (localConfirmed && remoteConfirmed) {
            state = MutualSasState.PAIRED
            expectedSasCode = null
            failedAttempts = 0
        }
        return SasConfirmResult.Ok
    }

    private fun resetToIdle() {
        expectedSasCode = null
        localConfirmed = false
        remoteConfirmed = false
        failedAttempts = 0
        startedAtMs = 0L
        expiresAtMs = 0L
        state = MutualSasState.IDLE
    }

    companion object {
        const val SAS_DOMAIN_PREFIX = "coval-sas-v5"
        const val DEFAULT_PAIRING_TIMEOUT_MS = 120_000L
        const val MIN_PAIR_SECRET_BYTES = 32
        const val MAX_FAILED_ATTEMPTS = 5

        fun deriveSixDigitSas(
            pairSecret: ByteArray,
            deviceIdA: String,
            deviceIdB: String,
            sessionNonce: String,
        ): String {
            require(pairSecret.size >= MIN_PAIR_SECRET_BYTES) {
                "pairSecret must be at least $MIN_PAIR_SECRET_BYTES bytes."
            }
            require(pairSecret.any { it != 0.toByte() }) {
                "pairSecret must not be all zeros."
            }
            val id1 = deviceIdA.trim()
            val id2 = deviceIdB.trim()
            val nonce = sessionNonce.trim()
            require(id1.isNotEmpty() && id2.isNotEmpty()) { "Device IDs must be non-empty." }
            require(nonce.isNotEmpty()) { "sessionNonce must be non-empty." }
            require(id1 != id2) { "Device IDs must be distinct." }
            require('|' !in id1 && '|' !in id2 && '|' !in nonce) {
                "Device IDs and sessionNonce must not contain '|'."
            }

            val (first, second) = if (id1 <= id2) id1 to id2 else id2 to id1
            val transcript = "$SAS_DOMAIN_PREFIX|$first|$second|$nonce"

            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(pairSecret, "HmacSHA256"))
            val digest = mac.doFinal(transcript.toByteArray(Charsets.UTF_8))
            return try {
                val value =
                    ((digest[0].toInt() and 0x7F) shl 24) or
                        ((digest[1].toInt() and 0xFF) shl 16) or
                        ((digest[2].toInt() and 0xFF) shl 8) or
                        (digest[3].toInt() and 0xFF)
                val code = value % 1_000_000
                code.toString().padStart(6, '0')
            } finally {
                digest.fill(0)
            }
        }

        fun constantTimeEqualsSas(a: String?, b: String?): Boolean {
            if (a == null || b == null || a.length != 6 || b.length != 6) return false
            val ba = ByteArray(6)
            val bb = ByteArray(6)
            for (i in 0 until 6) {
                val ca = a[i]
                val cb = b[i]
                if (ca !in '0'..'9' || cb !in '0'..'9') return false
                ba[i] = ca.code.toByte()
                bb[i] = cb.code.toByte()
            }
            return MessageDigest.isEqual(ba, bb)
        }
    }
}
