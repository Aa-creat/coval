package dev.coval.core.transport

import java.io.File
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Pure-JVM / Android AES-256-GCM envelope (CVKS1) for protecting Edge relay
 * issue tokens and edge-client.pfx/p12 files at rest.
 *
 * Frame layout (binary): "CVKS1" (5 bytes) || IV (12 bytes) || ciphertext || GCM tag (16 bytes).
 * Token layout (string): "CVKS1:" + Base64(IV (12 bytes) || ciphertext || GCM tag (16 bytes)).
 */
object EdgeSecretEnvelope {
    private val MAGIC = "CVKS1".toByteArray(Charsets.US_ASCII)
    const val TOKEN_PREFIX = "CVKS1:"
    val AAD_TOKEN = "coval-edge-token-v5".toByteArray(Charsets.UTF_8)
    val AAD_PFX = "coval-edge-pfx-v5".toByteArray(Charsets.UTF_8)
    private const val IV_LEN = 12
    private const val TAG_BITS = 128

    fun isEncryptedBytes(data: ByteArray): Boolean {
        if (data.size <= MAGIC.size + IV_LEN + 16) return false
        for (i in MAGIC.indices) {
            if (data[i] != MAGIC[i]) return false
        }
        return true
    }

    fun hasMagicHeader(data: ByteArray): Boolean {
        if (data.size < MAGIC.size) return false
        for (i in MAGIC.indices) {
            if (data[i] != MAGIC[i]) return false
        }
        return true
    }

    fun encryptBytes(plain: ByteArray, key: SecretKey, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        require(iv.size == IV_LEN) { "Unexpected GCM IV length: ${iv.size}" }
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plain)
        val out = ByteArray(MAGIC.size + iv.size + ct.size)
        System.arraycopy(MAGIC, 0, out, 0, MAGIC.size)
        System.arraycopy(iv, 0, out, MAGIC.size, iv.size)
        System.arraycopy(ct, 0, out, MAGIC.size + iv.size, ct.size)
        return out
    }

    fun decryptBytes(framed: ByteArray, key: SecretKey, aad: ByteArray): ByteArray {
        require(isEncryptedBytes(framed)) { "Invalid CVKS1 envelope header or length." }
        val iv = framed.copyOfRange(MAGIC.size, MAGIC.size + IV_LEN)
        val ctOffset = MAGIC.size + IV_LEN
        val ctLen = framed.size - ctOffset
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(framed, ctOffset, ctLen)
    }

    fun encryptToken(plain: String, key: SecretKey): String {
        if (plain.isEmpty()) return ""
        val framed = encryptBytes(plain.toByteArray(Charsets.UTF_8), key, AAD_TOKEN)
        val payload = framed.copyOfRange(MAGIC.size, framed.size)
        return TOKEN_PREFIX + Base64.getEncoder().encodeToString(payload)
    }

    fun decryptToken(stored: String, key: SecretKey): String {
        if (stored.isEmpty()) return ""
        require(stored.startsWith(TOKEN_PREFIX)) { "Token is not CVKS1-encrypted." }
        val payload = Base64.getDecoder().decode(stored.removePrefix(TOKEN_PREFIX))
        val framed = ByteArray(MAGIC.size + payload.size)
        System.arraycopy(MAGIC, 0, framed, 0, MAGIC.size)
        System.arraycopy(payload, 0, framed, MAGIC.size, payload.size)
        return String(decryptBytes(framed, key, AAD_TOKEN), Charsets.UTF_8)
    }

    /**
     * Loads edge-client.pfx/p12 bytes. Plaintext files are automatically migrated in-place
     * to CVKS1 AES-256-GCM. Corrupted CVKS1 files fail closed without overwriting disk.
     */
    fun loadOrMigratePfxBytes(pfxFile: File, keyProvider: () -> SecretKey): ByteArray {
        val raw = pfxFile.readBytes()
        require(raw.isNotEmpty()) { "Client certificate file '${pfxFile.name}' is empty." }

        if (hasMagicHeader(raw)) {
            return runCatching {
                decryptBytes(raw, keyProvider(), AAD_PFX)
            }.getOrElse { ex ->
                throw IllegalStateException(
                    "Failed to decrypt CVKS1 client certificate '${pfxFile.name}'; refusing to overwrite.",
                    ex
                )
            }
        }

        // Legacy plaintext PFX: migrate atomically to CVKS1.
        runCatching {
            val encrypted = encryptBytes(raw, keyProvider(), AAD_PFX)
            val tmp = File(pfxFile.parentFile, "${pfxFile.name}.${System.nanoTime()}.tmp")
            try {
                tmp.writeBytes(encrypted)
                if (!tmp.renameTo(pfxFile)) {
                    pfxFile.writeBytes(encrypted)
                    tmp.delete()
                }
            } finally {
                if (tmp.exists()) tmp.delete()
            }
        }
        return raw
    }
}
