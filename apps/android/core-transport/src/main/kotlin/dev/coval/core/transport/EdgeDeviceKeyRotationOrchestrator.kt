package dev.coval.core.transport

import java.security.KeyFactory
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Hardware-keystore friendly ES256 [IdentityKeyProvider] backed by a [PrivateKey] handle
 * and X.509 SPKI DER bytes (no exportable key material required).
 */
class PrivateKeyEs256IdentityKeyProvider(
    private val privateKey: PrivateKey,
    spkiBytes: ByteArray,
) : IdentityKeyProvider {
    private val spkiDer: ByteArray = spkiBytes.copyOf()

    override val algorithm: IdentityKeyAlgorithm = IdentityKeyAlgorithm.ES256
    override val deviceId: String = IdentityKeyAlgorithm.computeDeviceId(spkiDer)

    override fun exportSubjectPublicKeyInfo(): ByteArray = spkiDer.copyOf()

    override fun signData(data: ByteArray): ByteArray {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(data)
        return EcdsaP256IdentityKeyProvider.derToIeeeP1363(signer.sign(), 32)
    }

    override fun verifyData(data: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != 64) return false
        return runCatching {
            val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer))
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(pubKey)
            verifier.update(data)
            verifier.verify(ieeeP1363ToDer(signature, 32))
        }.getOrDefault(false)
    }

    private fun ieeeP1363ToDer(sig: ByteArray, partLen: Int): ByteArray {
        val r = encodeDerUnsigned(sig, 0, partLen)
        val s = encodeDerUnsigned(sig, partLen, partLen)
        val totalLen = r.size + s.size
        val header = if (totalLen < 128) byteArrayOf(0x30, totalLen.toByte())
        else byteArrayOf(0x30, 0x81.toByte(), totalLen.toByte())
        return header + r + s
    }

    private fun encodeDerUnsigned(src: ByteArray, off: Int, len: Int): ByteArray {
        var start = off
        var remaining = len
        while (remaining > 1 && src[start].toInt() == 0) {
            start++
            remaining--
        }
        val needZeroPad = (src[start].toInt() and 0x80) != 0
        val outLen = remaining + if (needZeroPad) 1 else 0
        val out = ByteArray(2 + outLen)
        out[0] = 0x02
        out[1] = outLen.toByte()
        var dst = 2
        if (needZeroPad) out[dst++] = 0x00
        System.arraycopy(src, start, out, dst, remaining)
        return out
    }
}

/**
 * Two-phase zero-downtime device key rotation orchestrator for POST /v1/devices/rotate (#133, #116):
 * stages a candidate key, signs the dual-proof rotation transcript with old + new keys,
 * submits with outer old-key PoP, commits locally only after Edge accepts, and rolls back on failure.
 */
class EdgeDeviceKeyRotationOrchestrator(
    private val directoryClient: EdgeAccountDirectoryClient,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    private val inFlight = AtomicBoolean(false)

    fun rotateEs256(
        baseUrl: String,
        oldPrivateKey: PrivateKey,
        oldSpkiBytes: ByteArray,
        stageNewKey: () -> Pair<PrivateKey, ByteArray>,
        commitStagedKey: () -> Unit,
        rollbackStagedKey: () -> Unit,
        label: String? = null,
        reason: String? = null,
        onPeerRotationSigned: ((IdentityRotationPayload) -> Unit)? = null,
    ): EdgeRotateDeviceOutcome = rotate(
        baseUrl = baseUrl,
        oldKey = PrivateKeyEs256IdentityKeyProvider(oldPrivateKey, oldSpkiBytes),
        stageNewKey = {
            val (newPrivateKey, newSpkiBytes) = stageNewKey()
            PrivateKeyEs256IdentityKeyProvider(newPrivateKey, newSpkiBytes)
        },
        commitStagedKey = commitStagedKey,
        rollbackStagedKey = rollbackStagedKey,
        label = label,
        reason = reason,
        onPeerRotationSigned = onPeerRotationSigned,
    )

    fun rotate(
        baseUrl: String,
        oldKey: IdentityKeyProvider,
        stageNewKey: () -> IdentityKeyProvider,
        commitStagedKey: () -> Unit,
        rollbackStagedKey: () -> Unit,
        label: String? = null,
        reason: String? = null,
        onPeerRotationSigned: ((IdentityRotationPayload) -> Unit)? = null,
    ): EdgeRotateDeviceOutcome {
        if (!inFlight.compareAndSet(false, true)) {
            return EdgeRotateDeviceOutcome(
                statusCode = 409,
                ok = false,
                error = "rotation_in_progress",
            )
        }

        var staged = false
        var remoteAccepted = false
        try {
            val newProvider = stageNewKey()
            staged = true

            val request = EdgeDeviceRotationCodec.createSignedRequest(
                oldKey = oldKey,
                newKey = newProvider,
                timestampMs = clockMs(),
                label = label,
                reason = reason,
            )

            val outerPopSigner: EdgeRequestPopSigner = { method, path, body ->
                EdgeDeviceAuthSigner.sign(oldKey, method, path, body, clockMs())
            }

            val outcome = directoryClient.rotateDeviceKey(
                baseUrl = baseUrl,
                request = request,
                popSigner = outerPopSigner,
            )
            if (!outcome.ok) {
                try { rollbackStagedKey() } catch (_: Throwable) {}
                staged = false
                return outcome
            }

            remoteAccepted = true
            val peerRotation = if (onPeerRotationSigned != null) {
                try {
                    val nonceBytes = ByteArray(16).also { SecureRandom().nextBytes(it) }
                    val nonceHex = nonceBytes.joinToString("") { "%02x".format(it) }
                    IdentityRotationCoordinator.createSignedRotation(
                        oldProvider = oldKey,
                        newProvider = newProvider,
                        issuedAtMs = clockMs(),
                        nonceHex = nonceHex,
                    )
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    null
                }
            } else {
                null
            }

            commitStagedKey()
            staged = false
            if (peerRotation != null && onPeerRotationSigned != null) {
                try {
                    onPeerRotationSigned(peerRotation)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                }
            }
            return outcome
        } catch (ex: Throwable) {
            if (staged && !remoteAccepted) {
                try { rollbackStagedKey() } catch (_: Throwable) {}
            }
            throw ex
        } finally {
            inFlight.set(false)
        }
    }
}
