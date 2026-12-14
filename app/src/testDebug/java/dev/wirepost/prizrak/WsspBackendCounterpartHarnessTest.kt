package dev.wirepost.prizrak

import java.nio.charset.StandardCharsets
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private fun String.hexToBytes(): ByteArray {
    val clean = replace(Regex("\\s"), "").lowercase()
    require(clean.length % 2 == 0) { "hex string must have an even length" }
    return ByteArray(clean.length / 2) { index ->
        clean.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
}

@OptIn(WsspPrototypeV2Only::class)
class WsspBackendCounterpartHarnessTest {
    @Test
    fun backendHarnessDecryptsRequestAndEncryptsResponse() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val requestPlaintext = """{"op":"audit.echo","body":{"text":"hello reviewers"}}"""
            .toByteArray(StandardCharsets.UTF_8)
        val expectedResponse = """{"ok":true,"op":"audit.echo"}"""
            .toByteArray(StandardCharsets.UTF_8)
        val request = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = requestPlaintext,
        )

        val response = backend.handleSecureRpc(request) { plaintext ->
            assertArrayEquals(requestPlaintext, plaintext)
            expectedResponse
        }

        assertArrayEquals(expectedResponse, decryptServerEnvelope(response, keys))
    }

    @Test
    fun invalidAeadDoesNotBurnReplaySequence() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val validRequest = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = "body".toByteArray(StandardCharsets.UTF_8),
        )
        val tampered = TestEnvelope(
            header = validRequest.header,
            ciphertext = validRequest.ciphertext.also { it[0] = (it[0].toInt() xor 0x01).toByte() },
            tag = validRequest.tag,
        )

        assertThrows(BackendReject.InvalidAead::class.java) {
            backend.handleSecureRpc(tampered) { "never".toByteArray() }
        }

        val response = backend.handleSecureRpc(validRequest) { "ok".toByteArray(StandardCharsets.UTF_8) }
        assertArrayEquals("ok".toByteArray(StandardCharsets.UTF_8), decryptServerEnvelope(response, keys))
    }

    @Test
    fun duplicateSequenceIsRejectedAfterSuccessfulDecrypt() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val first = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = "first".toByteArray(StandardCharsets.UTF_8),
        )

        backend.handleSecureRpc(first) { "ok".toByteArray(StandardCharsets.UTF_8) }

        val replay = first // Resend sealed bytes. Never re-encrypt under an old sequence.
        assertThrows(BackendReject.Replay::class.java) {
            backend.handleSecureRpc(replay) { "never".toByteArray() }
        }
    }

    @Test
    fun duplicateMsgIdWithNewSequenceReturnsCachedLogicalResponse() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        var applyCount = 0
        val operation = { _: ByteArray ->
            applyCount += 1
            "applied-$applyCount".toByteArray(StandardCharsets.UTF_8)
        }

        val first = backend.handleSecureRpc(
            envelope = createClientEnvelope(
                sessionId = sessionId,
                keys = keys,
                seq = 1,
                timestampMs = 1_700_000_000_500,
                msgId = msgId(9),
                plaintext = "write".toByteArray(StandardCharsets.UTF_8),
            ),
            operation = operation,
        )
        val retry = backend.handleSecureRpc(
            envelope = createClientEnvelope(
                sessionId = sessionId,
                keys = keys,
                seq = 2,
                timestampMs = 1_700_000_000_501,
                msgId = msgId(9),
                plaintext = "write".toByteArray(StandardCharsets.UTF_8),
            ),
            operation = operation,
        )

        assertEquals(1, applyCount)
        assertArrayEquals(decryptServerEnvelope(first, keys), decryptServerEnvelope(retry, keys))
    }

    @Test
    fun duplicateMsgIdWithDifferentPayloadFailsClosedWithoutConsumingSequence() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        var applyCount = 0

        backend.handleSecureRpc(
            createClientEnvelope(
                sessionId = sessionId,
                keys = keys,
                seq = 1,
                timestampMs = 1_700_000_000_500,
                msgId = msgId(7),
                plaintext = "original-write".toByteArray(StandardCharsets.UTF_8),
            ),
        ) {
            applyCount += 1
            "ok-first".toByteArray(StandardCharsets.UTF_8)
        }

        assertThrows(BackendReject.IdempotencyMismatch::class.java) {
            backend.handleSecureRpc(
                createClientEnvelope(
                    sessionId = sessionId,
                    keys = keys,
                    seq = 2,
                    timestampMs = 1_700_000_000_501,
                    msgId = msgId(7),
                    plaintext = "different-write".toByteArray(StandardCharsets.UTF_8),
                ),
            ) {
                applyCount += 1
                "never".toByteArray(StandardCharsets.UTF_8)
            }
        }

        assertEquals(WsspReplayDecisionV2.Accepted, backend.replayDecision(2))
        val response = backend.handleSecureRpc(
            createClientEnvelope(
                sessionId = sessionId,
                keys = keys,
                seq = 3,
                timestampMs = 1_700_000_000_502,
                msgId = msgId(8),
                plaintext = "new-write".toByteArray(StandardCharsets.UTF_8),
            ),
        ) {
            applyCount += 1
            "ok-second".toByteArray(StandardCharsets.UTF_8)
        }

        assertEquals(2, applyCount)
        assertArrayEquals("ok-second".toByteArray(StandardCharsets.UTF_8), decryptServerEnvelope(response, keys))
    }

    @Test
    fun wrongRouteBindingIsRejectedWithoutConsumingSequence() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val wrongRouteRequest = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = "body".toByteArray(StandardCharsets.UTF_8),
            httpPath = "/v1/not-secure-rpc",
        )

        assertThrows(BackendReject.InvalidAead::class.java) {
            backend.handleSecureRpc(wrongRouteRequest) { "never".toByteArray() }
        }

        assertEquals(WsspReplayDecisionV2.Accepted, backend.replayDecision(1))
        val correctRouteRequest = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 2,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(2),
            plaintext = "body".toByteArray(StandardCharsets.UTF_8),
        )
        val response = backend.handleSecureRpc(correctRouteRequest) { "ok".toByteArray(StandardCharsets.UTF_8) }
        assertArrayEquals("ok".toByteArray(StandardCharsets.UTF_8), decryptServerEnvelope(response, keys))
    }

    @Test
    fun invalidPlaintextSchemaDoesNotConsumeReplaySequence() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val invalidSchemaRequest = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = "not-json-for-this-test".toByteArray(StandardCharsets.UTF_8),
        )

        assertThrows(BackendReject.InvalidPlaintextSchema::class.java) {
            backend.handleSecureRpc(
                envelope = invalidSchemaRequest,
                validatePlaintext = { false },
            ) { "never".toByteArray(StandardCharsets.UTF_8) }
        }

        assertEquals(WsspReplayDecisionV2.Accepted, backend.replayDecision(1))
        val corrected = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 2,
            timestampMs = 1_700_000_000_501,
            msgId = msgId(2),
            plaintext = """{"op":"audit.valid"}""".toByteArray(StandardCharsets.UTF_8),
        )
        val response = backend.handleSecureRpc(
            envelope = corrected,
            validatePlaintext = { plaintext -> plaintext.firstOrNull() == '{'.code.toByte() },
        ) { "ok".toByteArray(StandardCharsets.UTF_8) }

        assertArrayEquals("ok".toByteArray(StandardCharsets.UTF_8), decryptServerEnvelope(response, keys))
    }

    @Test
    fun revokedSessionAndBadTimestampFailClosed() {
        val keys = sessionKeys()
        val session = TestBackendSession(sessionId = sessionId, keys = keys)
        val backend = WsspBackendCounterpartHarness(session = session)
        backend.revoke()

        val request = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = "body".toByteArray(StandardCharsets.UTF_8),
        )
        assertThrows(BackendReject.RevokedSession::class.java) {
            backend.handleSecureRpc(request) { "never".toByteArray() }
        }

        val freshBackend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val staleRequest = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 2,
            timestampMs = 1_699_999_000_000,
            msgId = msgId(2),
            plaintext = "body".toByteArray(StandardCharsets.UTF_8),
        )
        assertThrows(BackendReject.TimestampOutOfRange::class.java) {
            freshBackend.handleSecureRpc(staleRequest) { "never".toByteArray() }
        }
    }

    @Test
    fun unknownAndExpiredSessionsFailClosedBeforeOperation() {
        val keys = sessionKeys()
        val wrongSessionId = ByteArray(16) { index -> (0xa0 + index).toByte() }
        val unknownSessionBackend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val unknownSessionRequest = createClientEnvelope(
            sessionId = wrongSessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = "body".toByteArray(StandardCharsets.UTF_8),
        )

        assertThrows(BackendReject.UnknownSession::class.java) {
            unknownSessionBackend.handleSecureRpc(unknownSessionRequest) { error("operation must not run") }
        }

        val expiredBackend = WsspBackendCounterpartHarness(
            session = TestBackendSession(
                sessionId = sessionId,
                keys = keys,
                expiresAtMs = 1_700_000_000_499,
            ),
            nowMs = 1_700_000_000_500,
        )
        val expiredRequest = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 2,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(2),
            plaintext = "body".toByteArray(StandardCharsets.UTF_8),
        )

        assertThrows(BackendReject.ExpiredSession::class.java) {
            expiredBackend.handleSecureRpc(expiredRequest) { error("operation must not run") }
        }
    }

    @Test
    fun concurrentDuplicateSequenceAppliesOperationOnce() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val request = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = "race-body".toByteArray(StandardCharsets.UTF_8),
        )
        val applyCount = AtomicInteger(0)
        val start = CountDownLatch(1)
        val executor = Executors.newFixedThreadPool(8)
        val results = Collections.synchronizedList(mutableListOf<Result<Unit>>())

        repeat(8) {
            executor.submit {
                start.await(5, TimeUnit.SECONDS)
                results += runCatching {
                    backend.handleSecureRpc(request) {
                        applyCount.incrementAndGet()
                        "ok".toByteArray(StandardCharsets.UTF_8)
                    }
                    Unit
                }
            }
        }

        start.countDown()
        executor.shutdown()
        assertTrue("executor did not finish", executor.awaitTermination(10, TimeUnit.SECONDS))

        assertEquals(1, applyCount.get())
        assertEquals(1, results.count { it.isSuccess })
        assertEquals(7, results.count { it.exceptionOrNull() is BackendReject.Replay })
    }

    @Test
    fun backendRejectMessagesDoNotLeakPayloadKeysOrFullIds() {
        val keys = sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = sessionId, keys = keys),
        )
        val secretPayload = "secret text reviewers must not see in logs"
        val request = createClientEnvelope(
            sessionId = sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId(1),
            plaintext = secretPayload.toByteArray(StandardCharsets.UTF_8),
            httpPath = "/v1/wrong-route",
        )

        val failure = assertThrows(BackendReject.InvalidAead::class.java) {
            backend.handleSecureRpc(request) { "never".toByteArray(StandardCharsets.UTF_8) }
        }

        val message = failure.message.orEmpty()
        assertFalse(message.contains(secretPayload))
        assertFalse(message.contains(sessionId.joinToString(separator = "") { "%02x".format(it) }))
        assertFalse(message.contains(keys.clientWriteKey().joinToString(separator = "") { "%02x".format(it) }))
    }

    private fun sessionKeys(): WsspSessionKeysV2 = WsspReviewTestVectors.sessionKeys(sessionId)

    private fun msgId(value: Int): ByteArray =
        ByteArray(16) { index -> (value + index).toByte() }

    private companion object {
        val sessionId = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff".hexToBytes()
    }
}
