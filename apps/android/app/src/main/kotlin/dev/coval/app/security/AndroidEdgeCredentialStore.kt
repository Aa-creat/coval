package dev.coval.app.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.coval.core.transport.EdgeDoorbellClient
import dev.coval.core.transport.EdgeSecretEnvelope
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Hardware-backed AndroidKeyStore AES-256-GCM protector for Edge relay issue tokens
 * and edge-client.pfx/p12 files, using CVKS1 framing with automatic plaintext migration.
 */
object AndroidEdgeCredentialStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "coval_edge_creds_aes256_v1"

    @Volatile
    private var hookRegistered = false

    fun ensureRegistered() {
        if (hookRegistered) return
        synchronized(this) {
            if (hookRegistered) return
            EdgeDoorbellClient.clientCertBytesLoader = { file -> loadOrMigratePfxBytes(file) }
            hookRegistered = true
        }
    }

    fun encryptToken(plain: String): String {
        if (plain.isEmpty()) return ""
        return EdgeSecretEnvelope.encryptToken(plain, getOrCreateSecretKey())
    }

    fun decryptToken(stored: String): String {
        if (stored.isEmpty()) return ""
        return EdgeSecretEnvelope.decryptToken(stored, getOrCreateSecretKey())
    }

    fun loadOrMigratePfxBytes(pfxFile: File): ByteArray =
        EdgeSecretEnvelope.loadOrMigratePfxBytes(pfxFile) { getOrCreateSecretKey() }

    private fun getOrCreateSecretKey(): SecretKey {
        synchronized(this) {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
            if (existing != null) return existing

            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()

            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            kg.init(spec)
            return kg.generateKey()
        }
    }
}
