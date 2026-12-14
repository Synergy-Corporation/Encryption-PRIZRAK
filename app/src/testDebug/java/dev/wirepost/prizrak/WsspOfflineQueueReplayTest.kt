package dev.wirepost.prizrak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test

class WsspOfflineQueueReplayTest {
    @OptIn(WsspPrototypeV2Only::class)
    @Test
    fun timeoutRetryThroughEncryptedBackendDoesNotDuplicateWriteOrReuseNonce() {
        val keys = WsspReviewTestVectors.sessionKeys()
        val backend = WsspBackendCounterpartHarness(
            session = TestBackendSession(sessionId = WsspReviewTestVectors.sessionId, keys = keys),
        )
        val payload = "fake encrypted offline mutation".toByteArray()
        val msgId = ByteArray(16) { 0x42 }
        var operationCount = 0

        val first = createClientEnvelope(
            sessionId = WsspReviewTestVectors.sessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = msgId,
            plaintext = payload,
        )
        val retry = createClientEnvelope(
            sessionId = WsspReviewTestVectors.sessionId,
            keys = keys,
            seq = 2,
            timestampMs = 1_700_000_000_501,
            msgId = msgId,
            plaintext = payload,
        )

        val firstNonce = WsspPrototypeV2.aesGcmNonce(keys.clientWriteIv(), epoch = 0, seq = 1)
        val retryNonce = WsspPrototypeV2.aesGcmNonce(keys.clientWriteIv(), epoch = 0, seq = 2)
        assertFalse("retry must not reuse the AES-GCM nonce", firstNonce.contentEquals(retryNonce))

        val firstResponse = backend.handleSecureRpc(first) {
            operationCount += 1
            "fake-write-ok".toByteArray()
        }
        val retryResponse = backend.handleSecureRpc(retry) {
            operationCount += 1
            "fake-write-duplicated".toByteArray()
        }

        assertEquals(1, operationCount)
        assertEquals(
            String(decryptServerEnvelope(firstResponse, keys)),
            String(decryptServerEnvelope(retryResponse, keys)),
        )
    }

    @Test
    fun timeoutRetryReusesStableMsgIdButAllocatesSequenceOnlyOncePerSendAttempt() {
        val queue = OfflineQueueHarness()
        val operation = queue.enqueue(payloadHash = "payload-a")

        val firstAttempt = queue.prepareSend(operation.id)
        queue.markNetworkTimeout(operation.id)
        val retry = queue.prepareRetry(operation.id)

        assertEquals(operation.msgId, retry.msgId)
        assertEquals(firstAttempt.seq + 1, retry.seq)
    }

    @Test
    fun serverAcceptedButClientMissedResponseDoesNotApplyDuplicateWrite() {
        val queue = OfflineQueueHarness()
        val backend = IdempotentBackendHarness()
        val operation = queue.enqueue(payloadHash = "payload-a")

        val firstAttempt = queue.prepareSend(operation.id)
        backend.apply(firstAttempt)
        queue.markNetworkTimeout(operation.id)
        val retry = queue.prepareRetry(operation.id)
        backend.apply(retry)

        assertEquals(1, backend.applyCount)
    }

    @Test
    fun logoutRevocationOrExpiryWhilePendingDiscardsQueueAndSession() {
        val queue = OfflineQueueHarness()
        val operation = queue.enqueue(payloadHash = "payload-a")
        queue.discardForLogoutOrRevocation()

        assertThrows(SessionUnavailable::class.java) {
            queue.prepareSend(operation.id)
        }
    }

    @Test
    fun crashBeforeDurableSequenceAdvanceForcesSessionDiscard() {
        val queue = OfflineQueueHarness()
        val operation = queue.enqueue(payloadHash = "payload-a")
        queue.markSequenceCommitUncertainForTest()

        assertThrows(SessionUnavailable::class.java) {
            queue.prepareSend(operation.id)
        }
    }

    private class OfflineQueueHarness {
        private val operations = LinkedHashMap<String, QueuedOperation>()
        private var nextSeq = 1L
        private var discarded = false
        private var uncertain = false
        private var idCounter = 1

        fun enqueue(payloadHash: String): QueuedOperation {
            ensureAvailable()
            val operation = QueuedOperation(
                id = "op-${idCounter++}",
                msgId = "msg-${idCounter++}",
                payloadHash = payloadHash,
            )
            operations[operation.id] = operation
            return operation
        }

        fun prepareSend(operationId: String): SendAttempt {
            ensureAvailable()
            val operation = operations.getValue(operationId)
            val seq = reserveSeq()
            return SendAttempt(seq = seq, msgId = operation.msgId, payloadHash = operation.payloadHash)
        }

        fun prepareRetry(operationId: String): SendAttempt =
            prepareSend(operationId)

        fun markNetworkTimeout(operationId: String) {
            ensureAvailable()
            operations.getValue(operationId)
        }

        fun markSequenceCommitUncertainForTest() {
            uncertain = true
        }

        fun discardForLogoutOrRevocation() {
            discarded = true
            operations.clear()
        }

        private fun reserveSeq(): Long {
            if (uncertain) throw SessionUnavailable()
            return nextSeq++
        }

        private fun ensureAvailable() {
            if (discarded) throw SessionUnavailable()
        }
    }

    private class IdempotentBackendHarness {
        private val applied = LinkedHashMap<String, String>()
        var applyCount = 0
            private set

        fun apply(attempt: SendAttempt) {
            val existingHash = applied[attempt.msgId]
            if (existingHash == null) {
                applied[attempt.msgId] = attempt.payloadHash
                applyCount += 1
            } else if (existingHash != attempt.payloadHash) {
                throw IdempotencyMismatch()
            }
        }
    }

    private data class QueuedOperation(
        val id: String,
        val msgId: String,
        val payloadHash: String,
    )

    private data class SendAttempt(
        val seq: Long,
        val msgId: String,
        val payloadHash: String,
    )

    private class SessionUnavailable : RuntimeException("discard session and re-handshake")
    private class IdempotencyMismatch : RuntimeException("same msg_id with different payload")
}
