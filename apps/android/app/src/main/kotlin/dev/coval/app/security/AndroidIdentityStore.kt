package dev.coval.app.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.coval.core.transport.LanTlsClient
import java.math.BigInteger
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager
import javax.security.auth.x500.X500Principal

data class AndroidDeviceIdentity(
    val deviceId: String,
    val spkiFingerprint: ByteArray,
    val keyManagers: Array<KeyManager>,
    val privateKey: PrivateKey,
    val spkiBytes: ByteArray
)

data class StagedAndroidIdentity(
    val alias: String,
    val identity: AndroidDeviceIdentity,
)

object AndroidIdentityStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val LEGACY_KEY_ALIAS = "coval_v5_mtls_p256_v2"
    private const val PREFS_NAME = "coval_identity_store_prefs"
    private const val PREF_ACTIVE_ALIAS = "active_key_alias"
    private val secureRandom = SecureRandom()

    @Volatile
    private var activeAlias: String = LEGACY_KEY_ALIAS

    @Volatile
    private var cached: AndroidDeviceIdentity? = null

    fun initialize(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val persisted = prefs.getString(PREF_ACTIVE_ALIAS, null)?.trim().orEmpty()
        if (persisted.isNotEmpty() && persisted != activeAlias) {
            synchronized(this) {
                if (persisted != activeAlias) {
                    activeAlias = persisted
                    cached = null
                }
            }
        }
    }

    fun loadOrCreate(): AndroidDeviceIdentity {
        cached?.let { return it }
        synchronized(this) {
            cached?.let { return it }
            return loadOrCreateAliasLocked(activeAlias).also { cached = it }
        }
    }

    /**
     * Generates a brand-new hardware-backed ECDSA P-256 key under a unique alias
     * without touching the currently active identity alias (two-phase rotation).
     */
    fun stageCandidateIdentity(): StagedAndroidIdentity = synchronized(this) {
        val randBytes = ByteArray(4)
        secureRandom.nextBytes(randBytes)
        val randHex = randBytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        val alias = "${LEGACY_KEY_ALIAS}_rot_${System.currentTimeMillis()}_$randHex"
        val identity = loadOrCreateAliasLocked(alias)
        StagedAndroidIdentity(alias = alias, identity = identity)
    }

    /**
     * Persists the staged alias as active, swaps the in-memory cached identity,
     * and deletes the superseded AndroidKeyStore alias on a best-effort basis.
     */
    fun commitStagedIdentity(context: Context, staged: StagedAndroidIdentity): AndroidDeviceIdentity = synchronized(this) {
        val oldAlias = activeAlias
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        check(prefs.edit().putString(PREF_ACTIVE_ALIAS, staged.alias).commit()) {
            "Failed to persist rotated AndroidKeyStore alias."
        }
        activeAlias = staged.alias
        cached = staged.identity
        if (oldAlias != staged.alias) {
            deleteAliasBestEffort(oldAlias)
        }
        staged.identity
    }

    /**
     * Deletes a staged candidate AndroidKeyStore alias without modifying the active identity.
     */
    fun rollbackStagedIdentity(staged: StagedAndroidIdentity) = synchronized(this) {
        if (staged.alias != activeAlias) {
            deleteAliasBestEffort(staged.alias)
        }
    }

    private fun deleteAliasBestEffort(alias: String) {
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
    }

    private fun loadOrCreateAliasLocked(alias: String): AndroidDeviceIdentity {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (!ks.containsAlias(alias)) {
            val now = System.currentTimeMillis()
            val tenYearsMs = 10L * 365L * 24L * 3600L * 1000L
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                // Conscrypt/BoringSSL signs TLS 1.3 CertificateVerify via NONEwithECDSA as well as SHA-256/384.
                .setDigests(
                    KeyProperties.DIGEST_NONE,
                    KeyProperties.DIGEST_SHA256,
                    KeyProperties.DIGEST_SHA384
                )
                .setCertificateSubject(X500Principal("CN=coval-android-device"))
                .setCertificateSerialNumber(BigInteger.ONE)
                .setCertificateNotBefore(Date(now - 300_000L))
                .setCertificateNotAfter(Date(now + tenYearsMs))
                .build()

            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER)
            kpg.initialize(spec)
            kpg.generateKeyPair()
        }

        val privateKey = ks.getKey(alias, null) as PrivateKey
        val chain = ks.getCertificateChain(alias).map { it as X509Certificate }.toTypedArray()
        val cert = chain.first()
        val fp = LanTlsClient.computeSpkiFingerprint(cert)
        val deviceId = LanTlsClient.computeDeviceId(cert)

        // Always present our self-signed P-256 leaf certificate regardless of server CertificateRequest issuers.
        val keyManager = object : X509ExtendedKeyManager() {
            override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> =
                arrayOf(alias)

            override fun chooseClientAlias(
                keyType: Array<out String>?,
                issuers: Array<out Principal>?,
                socket: Socket?
            ): String = alias

            override fun chooseEngineClientAlias(
                keyType: Array<out String>?,
                issuers: Array<out Principal>?,
                engine: SSLEngine?
            ): String = alias

            override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> =
                arrayOf(alias)

            override fun chooseServerAlias(
                keyType: String?,
                issuers: Array<out Principal>?,
                socket: Socket?
            ): String = alias

            override fun chooseEngineServerAlias(
                keyType: String?,
                issuers: Array<out Principal>?,
                engine: SSLEngine?
            ): String = alias

            override fun getCertificateChain(requestedAlias: String?): Array<X509Certificate>? =
                if (requestedAlias == alias) chain else null

            override fun getPrivateKey(requestedAlias: String?): PrivateKey? =
                if (requestedAlias == alias) privateKey else null
        }

        return AndroidDeviceIdentity(
            deviceId = deviceId,
            spkiFingerprint = fp,
            keyManagers = arrayOf(keyManager),
            privateKey = privateKey,
            spkiBytes = cert.publicKey.encoded
        )
    }
}
