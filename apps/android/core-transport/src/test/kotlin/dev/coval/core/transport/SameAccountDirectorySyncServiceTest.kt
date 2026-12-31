package dev.coval.core.transport

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class SameAccountDirectorySyncServiceTest {
    private val baseUrl = "https://coval-edge.example.com"
    private val fixedNowMs = 1798000000000L
    private val localId = "a".repeat(64)
    private val pairedId = "b".repeat(64)
    private val unpairedId = "c".repeat(64)
    private val revokedId = "d".repeat(64)
    private val reqId = "0123456789abcdef0123456789abcdef"
    private val callerPub = "A".repeat(43)

    private fun generateEs256KeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    private data class RecordedCall(
        val method: String,
        val url: String,
        val headers: Map<String, String>,
        val bodyBytes: ByteArray?,
    )

    @Test
    fun refreshDirectoryAndReconcile_purgesRevokedAndNeverAutoPairsUnpaired() {
        val kp = generateEs256KeyPair()
        val dirCalls = mutableListOf<RecordedCall>()
        val dirTransport = EdgeDirectoryHttpTransport { method, url, headers, body ->
            dirCalls += RecordedCall(method, url, headers, body)
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"subject":"user@example.com","devices":[""" +
                    """{"deviceId":"$localId","alg":"ES256","spkiBase64":"k0","subject":"user@example.com","enrolledAtMs":1},""" +
                    """{"deviceId":"$pairedId","alg":"ES256","spkiBase64":"k1","subject":"user@example.com","enrolledAtMs":2},""" +
                    """{"deviceId":"$unpairedId","alg":"ES256","spkiBase64":"k2","subject":"user@example.com","enrolledAtMs":3,"label":"Desktop"},""" +
                    """{"deviceId":"$revokedId","alg":"ES256","spkiBase64":"k3","subject":"user@example.com","enrolledAtMs":4,"revokedAtMs":5,"revokeReason":"lost"}""" +
                    """]}""",
            )
        }
        val qpTransport = EdgeQuickPairHttpTransport { _, _, _, _ ->
            error("Unexpected quick-pair request")
        }
        val service = SameAccountDirectorySyncService(
            directoryClient = EdgeAccountDirectoryClient(transport = dirTransport),
            quickPairClient = EdgeQuickPairClient(transport = qpTransport),
            clockMs = { fixedNowMs },
        )

        val purged = mutableListOf<String>()
        val snap = service.refreshDirectoryAndReconcile(
            baseUrl = baseUrl,
            localDeviceId = localId,
            keyPair = kp,
            localTrustedDeviceIds = listOf(pairedId, revokedId),
            onPurgeLocalTrust = { purged += it },
        )

        assertTrue(snap.ok)
        assertNotNull(snap.reconciliation)
        assertEquals(listOf(revokedId), purged)
        assertEquals(listOf(unpairedId), snap.reconciliation!!.quickPairCandidateDeviceIds)
        assertEquals(1, dirCalls.size)
        assertTrue(dirCalls.single().url.endsWith(EdgeAccountDirectoryClient.DEVICES_PATH))
        assertTrue(dirCalls.single().headers.containsKey(EdgeDeviceRequestHeaders.HEADER_SIGNATURE))
    }

    @Test
    fun refreshDirectoryAndReconcile_rejectsInvalidLocalIdBeforeHttp_andSkipsPurgeOnServerError() {
        val kp = generateEs256KeyPair()
        val dirCalls = mutableListOf<RecordedCall>()
        val dirTransport = EdgeDirectoryHttpTransport { method, url, headers, body ->
            dirCalls += RecordedCall(method, url, headers, body)
            EdgeDirectoryHttpRawResponse(429, """{"ok":false,"error":"rate_limited"}""")
        }
        val qpTransport = EdgeQuickPairHttpTransport { _, _, _, _ ->
            EdgeQuickPairHttpRawResponse(200, """{"ok":true}""")
        }
        val service = SameAccountDirectorySyncService(
            directoryClient = EdgeAccountDirectoryClient(transport = dirTransport),
            quickPairClient = EdgeQuickPairClient(transport = qpTransport),
            clockMs = { fixedNowMs },
        )

        var threw = false
        try {
            service.refreshDirectoryAndReconcile(baseUrl, "bad-id", kp, listOf(pairedId))
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
        assertTrue(dirCalls.isEmpty())

        val purged = mutableListOf<String>()
        val failed = service.refreshDirectoryAndReconcile(
            baseUrl = baseUrl,
            localDeviceId = localId,
            keyPair = kp,
            localTrustedDeviceIds = listOf(pairedId),
            onPurgeLocalTrust = { purged += it },
        )
        assertFalse(failed.ok)
        assertEquals(429, failed.statusCode)
        assertNull(failed.reconciliation)
        assertEquals("rate_limited", failed.error)
        assertTrue(purged.isEmpty())
    }

    @Test
    fun listRejectCancelAndRevoke_attachPopHeadersAndGateLocalPurgeOnServerOk() {
        val kp = generateEs256KeyPair()
        val dirCalls = mutableListOf<RecordedCall>()
        var revokeAttempt = 0
        val dirTransport = EdgeDirectoryHttpTransport { method, url, headers, body ->
            dirCalls += RecordedCall(method, url, headers, body)
            revokeAttempt++
            if (revokeAttempt == 1) {
                EdgeDirectoryHttpRawResponse(500, """{"ok":false,"error":"internal"}""")
            } else {
                EdgeDirectoryHttpRawResponse(
                    200,
                    """{"ok":true,"record":{"deviceId":"${pairedId.uppercase()}","alg":"ES256","spkiBase64":"k1","subject":"u","enrolledAtMs":1,"revokedAtMs":2}}""",
                )
            }
        }

        val qpCalls = mutableListOf<RecordedCall>()
        val qpTransport = EdgeQuickPairHttpTransport { method, url, headers, body ->
            qpCalls += RecordedCall(method, url, headers, body)
            when {
                url.endsWith(EdgeQuickPairClient.PENDING_PATH) -> EdgeQuickPairHttpRawResponse(
                    200,
                    """{"ok":true,"requests":[{"requestId":"$reqId","callerDeviceId":"$unpairedId","targetDeviceId":"$localId","alg":"X25519","status":"pending","callerEphemeralPubKeyB64":"$callerPub","createdAtMs":1,"expiresAtMs":2}]}""",
                )
                url.endsWith(EdgeQuickPairClient.REJECT_PATH) -> EdgeQuickPairHttpRawResponse(
                    200,
                    """{"ok":true,"status":"rejected"}""",
                )
                url.endsWith(EdgeQuickPairClient.CANCEL_PATH) -> EdgeQuickPairHttpRawResponse(
                    200,
                    """{"ok":true,"status":"cancelled"}""",
                )
                else -> error("Unexpected path: $url")
            }
        }

        val service = SameAccountDirectorySyncService(
            directoryClient = EdgeAccountDirectoryClient(transport = dirTransport),
            quickPairClient = EdgeQuickPairClient(transport = qpTransport),
            clockMs = { fixedNowMs },
        )

        val pending = service.listIncomingRequests(baseUrl, kp)
        assertTrue(pending.ok)
        assertEquals(1, pending.requests.size)
        assertEquals(reqId, pending.requests.single().requestId)

        val rejected = service.rejectIncomingRequest(baseUrl, kp, reqId)
        assertTrue(rejected.ok)
        assertEquals("rejected", rejected.status)

        val cancelled = service.cancelOutgoingRequest(baseUrl, kp, reqId)
        assertTrue(cancelled.ok)
        assertEquals("cancelled", cancelled.status)

        assertEquals(3, qpCalls.size)
        assertTrue(qpCalls.all { it.headers.containsKey(EdgeDeviceRequestHeaders.HEADER_SIGNATURE) })

        val purged = mutableListOf<String>()
        val failRevoke = service.revokeDeviceAndPurgeLocalTrust(baseUrl, kp, pairedId, "lost") { purged += it }
        assertFalse(failRevoke.ok)
        assertTrue(purged.isEmpty())

        val okRevoke = service.revokeDeviceAndPurgeLocalTrust(baseUrl, kp, pairedId, "lost") { purged += it }
        assertTrue(okRevoke.ok)
        assertEquals(listOf(pairedId), purged)
        assertTrue(dirCalls.all { it.url.endsWith(EdgeAccountDirectoryClient.REVOKE_PATH) })
    }

    @Test
    fun privateKeySpkiOverload_copiesSpkiDefensively_andValidatesInputsBeforeHttp() {
        val kp = generateEs256KeyPair()
        val spki = kp.public.encoded.copyOf()
        val expectedDeviceId = EdgeDeviceAuthSigner.computeDeviceIdHex(spki)

        val dirCalls = mutableListOf<RecordedCall>()
        val dirTransport = EdgeDirectoryHttpTransport { method, url, headers, body ->
            dirCalls += RecordedCall(method, url, headers, body)
            EdgeDirectoryHttpRawResponse(
                200,
                """{"ok":true,"record":{"deviceId":"$revokedId","alg":"ES256","spkiBase64":"k1","subject":"u","enrolledAtMs":1,"revokedAtMs":2}}""",
            )
        }
        val qpCalls = mutableListOf<RecordedCall>()
        val qpTransport = EdgeQuickPairHttpTransport { method, url, headers, body ->
            qpCalls += RecordedCall(method, url, headers, body)
            EdgeQuickPairHttpRawResponse(200, """{"ok":true,"requests":[]}""")
        }

        val service = SameAccountDirectorySyncService(
            directoryClient = EdgeAccountDirectoryClient(transport = dirTransport),
            quickPairClient = EdgeQuickPairClient(transport = qpTransport),
            clockMs = { fixedNowMs },
        )

        // Empty spkiBytes throws before signing.
        var emptyThrew = false
        try {
            service.createEs256PopSigner(kp.private, ByteArray(0))
        } catch (_: IllegalArgumentException) {
            emptyThrew = true
        }
        assertTrue(emptyThrew)

        // Mutating caller's spki array after signer creation does not alter derived deviceId.
        val signer = service.createEs256PopSigner(kp.private, spki)
        spki.fill(0)
        val headers = signer("GET", "/v1/devices", ByteArray(0))
        assertEquals(expectedDeviceId, headers[EdgeDeviceRequestHeaders.HEADER_DEVICE_ID])

        // Direct (privateKey, spkiBytes) overload works cleanly.
        val pending = service.listIncomingRequests(baseUrl, kp.private, kp.public.encoded)
        assertTrue(pending.ok)
        assertEquals(1, qpCalls.size)

        // Invalid targetDeviceId and requestId fail before HTTP.
        var badTargetThrew = false
        try {
            service.revokeDeviceAndPurgeLocalTrust(baseUrl, kp.private, kp.public.encoded, "not-hex")
        } catch (_: IllegalArgumentException) {
            badTargetThrew = true
        }
        assertTrue(badTargetThrew)
        assertTrue(dirCalls.isEmpty())

        var badRejectThrew = false
        try {
            service.rejectIncomingRequest(baseUrl, kp.private, kp.public.encoded, "bad-req")
        } catch (_: IllegalArgumentException) {
            badRejectThrew = true
        }
        assertTrue(badRejectThrew)

        var badCancelThrew = false
        try {
            service.cancelOutgoingRequest(baseUrl, kp.private, kp.public.encoded, "   ")
        } catch (_: IllegalArgumentException) {
            badCancelThrew = true
        }
        assertTrue(badCancelThrew)
        assertEquals(1, qpCalls.size)

        // Mismatched server record.deviceId does NOT purge an unrelated local peer.
        val purged = mutableListOf<String>()
        val mismatched = service.revokeDeviceAndPurgeLocalTrust(
            baseUrl = baseUrl,
            privateKey = kp.private,
            spkiBytes = kp.public.encoded,
            targetDeviceId = pairedId,
            onPurgeLocalTrust = { purged += it },
        )
        assertTrue(mismatched.ok)
        assertTrue(purged.isEmpty())
    }
}
