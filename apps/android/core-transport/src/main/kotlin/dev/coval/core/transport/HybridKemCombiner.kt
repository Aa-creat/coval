package dev.coval.core.transport

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Crypto-agile key-exchange suite identifiers and preference order for Issue #133 PQC migration.
 * Prefers hybrid post-quantum KEM suites over classical ECDH without dropping legacy compatibility.
 */
object HybridKemSuites {
    const val X25519_ML_KEM_768 = "X25519MLKEM768"
    const val P256_ML_KEM_768 = "P256MLKEM768"
    const val X25519 = "X25519"
    const val P256 = "P256"

    val PREFERENCE_ORDER: List<String> = listOf(
        X25519_ML_KEM_768,
        P256_ML_KEM_768,
        X25519,
        P256,
    )

    fun isSupported(suite: String?): Boolean =
        suite == X25519_ML_KEM_768 || suite == P256_ML_KEM_768 || suite == X25519 || suite == P256

    fun isHybridPqc(suite: String?): Boolean =
        suite == X25519_ML_KEM_768 || suite == P256_ML_KEM_768
}

/**
 * Selects the highest-priority mutually supported key-exchange suite, preventing downgrade to classical
 * when both peers support a hybrid post-quantum suite.
 */
object HybridKemNegotiator {
    fun negotiate(localSupported: Iterable<String>, remoteSupported: Iterable<String>): String? {
        val localSet = localSupported.toSet()
        val remoteSet = remoteSupported.toSet()
        for (candidate in HybridKemSuites.PREFERENCE_ORDER) {
            if (candidate in localSet && candidate in remoteSet) {
                return candidate
            }
        }
        return null
    }
}

/**
 * Domain-separated HKDF-SHA256 hybrid KEM shared-secret combiner (coval-hybrid-kem-v1).
 * Symmetric with Windows Coval.Core.Security.HybridKemCombiner.
 */
object HybridKemCombiner {
    const val SALT_PREFIX = "coval-hybrid-kem-salt-v1"
    const val INFO_PREFIX = "coval-hybrid-kem-v1"
    const val EXPECTED_SECRET_LENGTH = 32
    const val MIN_OUTPUT_LENGTH = 16
    const val MAX_OUTPUT_LENGTH = 64

    fun combine(
        suite: String,
        classicalSharedSecret: ByteArray,
        pqcSharedSecret: ByteArray,
        transcriptContext: ByteArray,
        outputLength: Int = 32,
    ): ByteArray {
        require(HybridKemSuites.isSupported(suite)) { "Unsupported KEM suite: $suite" }
        require(outputLength in MIN_OUTPUT_LENGTH..MAX_OUTPUT_LENGTH) {
            "outputLength must be in [$MIN_OUTPUT_LENGTH, $MAX_OUTPUT_LENGTH]."
        }
        require(classicalSharedSecret.size == EXPECTED_SECRET_LENGTH) {
            "classicalSharedSecret must be $EXPECTED_SECRET_LENGTH bytes."
        }
        require(!isAllZero(classicalSharedSecret)) { "classicalSharedSecret must not be all zeros." }

        val hybrid = HybridKemSuites.isHybridPqc(suite)
        if (hybrid) {
            require(pqcSharedSecret.size == EXPECTED_SECRET_LENGTH) {
                "pqcSharedSecret must be $EXPECTED_SECRET_LENGTH bytes for hybrid suite $suite."
            }
            require(!isAllZero(pqcSharedSecret)) { "pqcSharedSecret must not be all zeros." }
        } else {
            require(pqcSharedSecret.isEmpty()) { "pqcSharedSecret must be empty for classical suite $suite." }
        }

        val salt = MessageDigest.getInstance("SHA-256")
            .digest("$SALT_PREFIX\n$suite".toByteArray(Charsets.UTF_8))
        val infoHeader = "$INFO_PREFIX\n$suite\n${transcriptContext.size}:".toByteArray(Charsets.UTF_8)
        val info = ByteArray(infoHeader.size + transcriptContext.size)
        System.arraycopy(infoHeader, 0, info, 0, infoHeader.size)
        System.arraycopy(transcriptContext, 0, info, infoHeader.size, transcriptContext.size)

        val ikm = ByteArray(classicalSharedSecret.size + pqcSharedSecret.size)
        var prk: ByteArray? = null
        try {
            System.arraycopy(classicalSharedSecret, 0, ikm, 0, classicalSharedSecret.size)
            if (hybrid) {
                System.arraycopy(pqcSharedSecret, 0, ikm, classicalSharedSecret.size, pqcSharedSecret.size)
            }
            prk = hmacSha256(salt, ikm)
            return hkdfExpand(prk, info, outputLength)
        } finally {
            ikm.fill(0)
            prk?.fill(0)
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun hkdfExpand(prk: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(outputLength)
        var prev = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
            while (offset < outputLength) {
                mac.reset()
                mac.update(prev)
                mac.update(info)
                mac.update(counter.toByte())
                val next = mac.doFinal()
                prev.fill(0)
                prev = next
                val toCopy = minOf(prev.size, outputLength - offset)
                System.arraycopy(prev, 0, out, offset, toCopy)
                offset += toCopy
                counter++
            }
        } finally {
            prev.fill(0)
        }
        return out
    }

    private fun isAllZero(bytes: ByteArray): Boolean {
        var acc = 0
        for (b in bytes) {
            acc = acc or (b.toInt() and 0xFF)
        }
        return acc == 0
    }
}
