package dev.coval.core.transport

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object SasPairSecretKdf {
    private val INFO_BYTES = "coval-pair-secret-v5".toByteArray(StandardCharsets.UTF_8)

    fun derivePairSecretHex(
        fpInitiator: ByteArray,
        fpResponder: ByteArray,
        nonceInitiator: ByteArray,
        nonceResponder: ByteArray
    ): String {
        require(fpInitiator.size == 32 && fpResponder.size == 32) { "SPKI fingerprints must be 32 bytes." }
        require(nonceInitiator.size == 32 && nonceResponder.size == 32) { "SAS nonces must be 32 bytes." }
        val saltInput = "coval-sas-secret-v5|${fpInitiator.toLowerHex()}|${fpResponder.toLowerHex()}"
        val salt = MessageDigest.getInstance("SHA-256").digest(saltInput.toByteArray(StandardCharsets.UTF_8))
        val ikm = ByteArray(64).apply {
            System.arraycopy(nonceInitiator, 0, this, 0, 32)
            System.arraycopy(nonceResponder, 0, this, 32, 32)
        }
        val prk = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(salt, "HmacSHA256"))
        }.doFinal(ikm)
        val okm = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(prk, "HmacSHA256"))
            update(INFO_BYTES)
            update(1.toByte())
        }.doFinal()
        return okm.toLowerHex()
    }
}

class SasPairingInitiator(
    private val fpInitiator: ByteArray,
    private val fpResponder: ByteArray,
    explicitNonceInit: ByteArray? = null
) {
    private val nonceInit: ByteArray = explicitNonceInit?.copyOf() ?: ByteArray(32).also { SecureRandom().nextBytes(it) }
    val commitHex: String
    var derivedSasCode: String? = null
        private set
    var derivedPairSecretHex: String? = null
        private set

    init {
        require(fpInitiator.size == 32 && fpResponder.size == 32 && nonceInit.size == 32)
        commitHex = SasAndQrCrypto.computeSasCommit(fpInitiator, fpResponder, nonceInit).toLowerHex()
    }

    fun onResponderNonce(nonceResponderHex: String): String {
        val nonceResp = nonceResponderHex.fromHex()
        require(nonceResp.size == 32) { "Responder nonce must be 32 bytes." }
        derivedSasCode = SasAndQrCrypto.deriveSixDigitSas(fpInitiator, fpResponder, nonceInit, nonceResp)
        derivedPairSecretHex = SasPairSecretKdf.derivePairSecretHex(fpInitiator, fpResponder, nonceInit, nonceResp)
        return nonceInit.toLowerHex()
    }
}

class SasPairingResponder(
    private val fpInitiator: ByteArray,
    private val fpResponder: ByteArray,
    explicitNonceResp: ByteArray? = null
) {
    private val nonceResp: ByteArray = explicitNonceResp?.copyOf() ?: ByteArray(32).also { SecureRandom().nextBytes(it) }
    private var receivedCommit: ByteArray? = null
    var derivedSasCode: String? = null
        private set
    var derivedPairSecretHex: String? = null
        private set

    init {
        require(fpInitiator.size == 32 && fpResponder.size == 32 && nonceResp.size == 32)
    }

    fun onInitiatorCommit(commitHex: String): String {
        val commit = commitHex.fromHex()
        require(commit.size == 32) { "Commit must be 32 bytes." }
        receivedCommit = commit
        return nonceResp.toLowerHex()
    }

    fun verifyRevealAndDerive(nonceInitiatorHex: String): Result<String> {
        val expectedCommit = receivedCommit ?: return Result.failure(IllegalStateException("ERR_SAS_COMMIT_MISSING"))
        val nonceInit = runCatching { nonceInitiatorHex.fromHex() }.getOrNull()
            ?: return Result.failure(IllegalArgumentException("ERR_SAS_COMMIT_MISMATCH"))
        if (nonceInit.size != 32 || !SasAndQrCrypto.verifySasCommit(expectedCommit, fpInitiator, fpResponder, nonceInit)) {
            return Result.failure(SecurityException("ERR_SAS_COMMIT_MISMATCH"))
        }
        val sas = SasAndQrCrypto.deriveSixDigitSas(fpInitiator, fpResponder, nonceInit, nonceResp)
        derivedSasCode = sas
        derivedPairSecretHex = SasPairSecretKdf.derivePairSecretHex(fpInitiator, fpResponder, nonceInit, nonceResp)
        return Result.success(sas)
    }
}

object QrPairingVerifier {
    const val URI_PREFIX = "coval://pair/v5/"

    fun encodeUriJson(jsonPayload: String): String {
        val b64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(jsonPayload.toByteArray(StandardCharsets.UTF_8))
        return URI_PREFIX + b64
    }

    fun decodeUriJson(uri: String): String {
        require(uri.startsWith(URI_PREFIX)) { "Invalid Coval v5 QR pairing URI prefix." }
        val encoded = uri.removePrefix(URI_PREFIX).trim()
        val bytes = Base64.getUrlDecoder().decode(encoded)
        return String(bytes, StandardCharsets.UTF_8)
    }

    fun verifyScannerTag(
        kQr: ByteArray,
        fpScanner: ByteArray,
        fpHost: ByteArray,
        sessionNonce32: ByteArray,
        presentedTag: ByteArray
    ): Boolean {
        if (presentedTag.size != 32) return false
        val expected = SasAndQrCrypto.computeQrScannerHmac(kQr, fpScanner, fpHost, sessionNonce32)
        return MessageDigest.isEqual(expected, presentedTag)
    }

    fun verifyHostTag(
        kQr: ByteArray,
        fpScanner: ByteArray,
        fpHost: ByteArray,
        sessionNonce32: ByteArray,
        presentedTag: ByteArray
    ): Boolean {
        if (presentedTag.size != 32) return false
        val expected = SasAndQrCrypto.computeQrHostHmac(kQr, fpScanner, fpHost, sessionNonce32)
        return MessageDigest.isEqual(expected, presentedTag)
    }
}

object DoorbellCrypto {
    private const val NONCE_SIZE = 12
    private const val TAG_BITS = 128
    const val MAX_CIPHERTEXT_BYTES = 512

    fun encryptDoorbell(pairKey32: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
        val nonce = ByteArray(NONCE_SIZE).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(pairKey32, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        val cipherAndTag = cipher.doFinal(plaintext)
        val out = ByteArray(NONCE_SIZE + cipherAndTag.size)
        require(out.size <= MAX_CIPHERTEXT_BYTES) { "Encrypted doorbell exceeds 512-byte ceiling." }
        System.arraycopy(nonce, 0, out, 0, NONCE_SIZE)
        System.arraycopy(cipherAndTag, 0, out, NONCE_SIZE, cipherAndTag.size)
        return out
    }

    fun decryptDoorbell(pairKey32: ByteArray, blob: ByteArray, aad: ByteArray): ByteArray {
        require(pairKey32.size == 32) { "pairKey must be 32 bytes." }
        require(blob.size in (NONCE_SIZE + 16)..MAX_CIPHERTEXT_BYTES) { "Invalid doorbell ciphertext length." }
        val nonce = blob.copyOfRange(0, NONCE_SIZE)
        val cipherAndTag = blob.copyOfRange(NONCE_SIZE, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(pairKey32, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(cipherAndTag)
    }

    fun deriveRendezvousId(pairKey32: ByteArray, timeBucket: Long): String {
        require(pairKey32.size == 32)
        val md = MessageDigest.getInstance("SHA-256")
        md.update("coval-rv-v5".toByteArray(StandardCharsets.US_ASCII))
        md.update(pairKey32)
        md.update(timeBucket.toString().toByteArray(StandardCharsets.US_ASCII))
        return md.digest().toLowerHex()
    }
}

internal fun ByteArray.toLowerHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

internal fun String.fromHex(): ByteArray {
    require(length % 2 == 0) { "Odd hex length." }
    return ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}
