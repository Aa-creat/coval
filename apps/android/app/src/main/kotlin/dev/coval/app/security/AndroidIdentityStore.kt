package dev.coval.app.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.coval.core.transport.LanTlsClient
import java.math.BigInteger
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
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

object AndroidIdentityStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "coval_v5_mtls_p256_v2"

    @Volatile
    private var cached: AndroidDeviceIdentity? = null

    fun loadOrCreate(): AndroidDeviceIdentity {
        cached?.let { return it }
        synchronized(this) {
            cached?.let { return it }
            return loadOrCreateLocked().also { cached = it }
        }
    }

    private fun loadOrCreateLocked(): AndroidDeviceIdentity {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (!ks.containsAlias(KEY_ALIAS)) {
            val now = System.currentTimeMillis()
            val tenYearsMs = 10L * 365L * 24L * 3600L * 1000L
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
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

        val privateKey = ks.getKey(KEY_ALIAS, null) as PrivateKey
        val chain = ks.getCertificateChain(KEY_ALIAS).map { it as X509Certificate }.toTypedArray()
        val cert = chain.first()
        val fp = LanTlsClient.computeSpkiFingerprint(cert)
        val deviceId = LanTlsClient.computeDeviceId(cert)

        // Always present our self-signed P-256 leaf certificate regardless of server CertificateRequest issuers.
        val keyManager = object : X509ExtendedKeyManager() {
            override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> =
                arrayOf(KEY_ALIAS)

            override fun chooseClientAlias(
                keyType: Array<out String>?,
                issuers: Array<out Principal>?,
                socket: Socket?
            ): String = KEY_ALIAS

            override fun chooseEngineClientAlias(
                keyType: Array<out String>?,
                issuers: Array<out Principal>?,
                engine: SSLEngine?
            ): String = KEY_ALIAS

            override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String> =
                arrayOf(KEY_ALIAS)

            override fun chooseServerAlias(
                keyType: String?,
                issuers: Array<out Principal>?,
                socket: Socket?
            ): String = KEY_ALIAS

            override fun chooseEngineServerAlias(
                keyType: String?,
                issuers: Array<out Principal>?,
                engine: SSLEngine?
            ): String = KEY_ALIAS

            override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
                if (alias == KEY_ALIAS) chain else null

            override fun getPrivateKey(alias: String?): PrivateKey? =
                if (alias == KEY_ALIAS) privateKey else null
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
