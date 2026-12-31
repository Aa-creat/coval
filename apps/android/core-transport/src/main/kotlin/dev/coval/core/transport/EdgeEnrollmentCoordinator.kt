package dev.coval.core.transport

import java.security.KeyPair
import java.security.PrivateKey
import java.util.Locale

/**
 * Symmetric coordinator tying [EdgeAccountDirectoryClient], [EdgeEnrollmentCodec], and
 * [EdgeDeviceAuthSigner] together for Cloudflare Access one-time enrollment, PoP-authenticated
 * device directory sync, and remote device revocation (#116, #173, #133).
 *
 * Compatible with Android KeyStore non-exportable [PrivateKey] instances via the
 * `(privateKey, spkiBytes)` overloads. Never persists the Cloudflare Access JWT.
 */
class EdgeEnrollmentCoordinator(
    private val directoryClient: EdgeAccountDirectoryClient,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    /**
     * Creates an [EdgeRequestPopSigner] bound to an ECDSA P-256 device identity key
     * (compatible with non-exportable Android KeyStore keys).
     */
    fun createEs256PopSigner(
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
    ): EdgeRequestPopSigner {
        require(spkiBytes.isNotEmpty()) { "spkiBytes must not be empty." }
        val spkiCopy = spkiBytes.copyOf()
        return { method, path, body ->
            EdgeDeviceAuthSigner.signEs256(
                privateKey = privateKey,
                spkiBytes = spkiCopy,
                method = method,
                path = path,
                body = body,
                timestampMs = clockMs(),
            )
        }
    }

    fun createEs256PopSigner(keyPair: KeyPair): EdgeRequestPopSigner =
        createEs256PopSigner(keyPair.private, keyPair.public.encoded)

    /**
     * Enrolls this Android device into DeviceRegistryDO / AccountDirectoryDO using a transient
     * Cloudflare Access JWT and an ES256 Proof-of-Possession signature over `coval-enroll-v5`.
     */
    fun enrollEs256(
        baseUrl: String,
        transientAccessJwt: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        deviceLabel: String? = null,
    ): EdgeDirectoryEnrollOutcome {
        require(spkiBytes.isNotEmpty()) { "spkiBytes must not be empty." }
        val signed = EdgeEnrollmentCodec.createEs256EnrollRequest(
            spkiBytes = spkiBytes,
            privateKey = privateKey,
            timestampMs = clockMs(),
        )
        val trimmedLabel = deviceLabel?.trim()?.takeIf { it.isNotEmpty() }
        val request = EdgeDirectoryEnrollRequest(
            deviceId = signed.deviceId,
            alg = signed.alg,
            devicePubKeyB64 = signed.devicePubKeyB64,
            timestampMs = signed.timestampMs,
            nonceHex = signed.nonceHex,
            popSignatureB64Url = signed.popSignatureB64Url,
            label = trimmedLabel,
        )
        return directoryClient.enroll(baseUrl, transientAccessJwt, request)
    }

    fun enrollEs256(
        baseUrl: String,
        transientAccessJwt: String,
        keyPair: KeyPair,
        deviceLabel: String? = null,
    ): EdgeDirectoryEnrollOutcome = enrollEs256(
        baseUrl = baseUrl,
        transientAccessJwt = transientAccessJwt,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        deviceLabel = deviceLabel,
    )

    /**
     * Lists all devices enrolled under the same account using per-device PoP authentication
     * (no Cloudflare Access JWT required after initial enrollment).
     */
    fun syncDevices(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
    ): EdgeDeviceListOutcome {
        val signer = createEs256PopSigner(privateKey, spkiBytes)
        return directoryClient.listDevices(baseUrl = baseUrl, accessJwt = null, popSigner = signer)
    }

    fun syncDevices(
        baseUrl: String,
        keyPair: KeyPair,
    ): EdgeDeviceListOutcome = syncDevices(baseUrl, keyPair.private, keyPair.public.encoded)

    /**
     * Revokes a device under the same account via per-device PoP authentication and invokes
     * [onLocalRevoked] with the normalized lowercase 64-hex device ID only when the server
     * confirms revocation (`outcome.ok == true`).
     *
     * Callers must ensure [onLocalRevoked] does not throw; because remote revocation is already
     * committed when [EdgeRevokeOutcome.ok] is `true`, an unhandled callback exception would
     * otherwise obscure the confirmed outcome.
     */
    fun revokeDevice(
        baseUrl: String,
        privateKey: PrivateKey,
        spkiBytes: ByteArray,
        targetDeviceId: String,
        reason: String? = null,
        onLocalRevoked: ((normalizedDeviceId: String) -> Unit)? = null,
    ): EdgeRevokeOutcome {
        val signer = createEs256PopSigner(privateKey, spkiBytes)
        val outcome = directoryClient.revokeDevice(
            baseUrl = baseUrl,
            deviceId = targetDeviceId,
            reason = reason,
            accessJwt = null,
            popSigner = signer,
        )
        if (outcome.ok) {
            val rawId = outcome.record?.deviceId?.takeIf { it.isNotBlank() } ?: targetDeviceId
            val normalizedId = rawId.trim().lowercase(Locale.ROOT)
            onLocalRevoked?.invoke(normalizedId)
        }
        return outcome
    }

    fun revokeDevice(
        baseUrl: String,
        keyPair: KeyPair,
        targetDeviceId: String,
        reason: String? = null,
        onLocalRevoked: ((normalizedDeviceId: String) -> Unit)? = null,
    ): EdgeRevokeOutcome = revokeDevice(
        baseUrl = baseUrl,
        privateKey = keyPair.private,
        spkiBytes = keyPair.public.encoded,
        targetDeviceId = targetDeviceId,
        reason = reason,
        onLocalRevoked = onLocalRevoked,
    )
}
