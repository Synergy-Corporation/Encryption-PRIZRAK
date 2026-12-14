package dev.wirepost.prizrak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class WsspFakeTwoDeviceSyncFlowTest {
    @Test
    fun deviceAWritesFakeMapMutationDeviceBPullsEncryptedDeltaAndRevocationStopsPull() {
        val deviceASessionId = WsspReviewTestVectors.sessionId
        val deviceBSessionId = WsspReviewHandshake.random(16)
        val keys = WsspReviewTestVectors.sessionKeys(deviceASessionId)
        val keysB = WsspReviewTestVectors.sessionKeys(deviceBSessionId)
        assertFalse(keys.clientWriteKey().contentEquals(keysB.clientWriteKey()))
        assertFalse(keys.serverWriteKey().contentEquals(keysB.serverWriteKey()))
        assertFalse(keys.clientWriteIv().contentEquals(keysB.clientWriteIv()))
        assertFalse(keys.serverWriteIv().contentEquals(keysB.serverWriteIv()))
        val deviceA = WsspBackendCounterpartHarness(TestBackendSession(sessionId = deviceASessionId, keys = keys))
        val deviceB = WsspBackendCounterpartHarness(TestBackendSession(sessionId = deviceBSessionId, keys = keysB))
        val canonicalFakeState = LinkedHashMap<String, ByteArray>()
        val fakeMutation = "fake sync mutation for a test record".toByteArray()
        val deviceAMsgId = ByteArray(16) { 0x0a }
        var writesApplied = 0

        val write = createClientEnvelope(
            sessionId = deviceASessionId,
            keys = keys,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = deviceAMsgId,
            plaintext = fakeMutation,
        )
        deviceA.handleSecureRpc(write) { plaintext ->
            writesApplied += 1
            canonicalFakeState["test:record:1"] = plaintext.copyOf()
            "cursor:1".toByteArray()
        }

        val retry = createClientEnvelope(
            sessionId = deviceASessionId,
            keys = keys,
            seq = 2,
            timestampMs = 1_700_000_000_501,
            msgId = deviceAMsgId,
            plaintext = fakeMutation,
        )
        deviceA.handleSecureRpc(retry) {
            writesApplied += 1
            "duplicate-write".toByteArray()
        }
        assertEquals("retry must not duplicate fake canonical write", 1, writesApplied)

        val pull = createClientEnvelope(
            sessionId = deviceBSessionId,
            keys = keysB,
            seq = 1,
            timestampMs = 1_700_000_000_500,
            msgId = ByteArray(16) { 0x0b },
            plaintext = "pull cursor:0".toByteArray(),
        )
        val delta = decryptServerEnvelope(
            envelope = deviceB.handleSecureRpc(pull) {
                canonicalFakeState.getValue("test:record:1")
            },
            keys = keysB,
        )
        assertTrue(String(delta).contains("fake sync mutation"))

        deviceB.revoke()
        val revokedPull = createClientEnvelope(
            sessionId = deviceBSessionId,
            keys = keysB,
            seq = 2,
            timestampMs = 1_700_000_000_501,
            msgId = ByteArray(16) { 0x0c },
            plaintext = "pull cursor:1".toByteArray(),
        )
        assertThrows(BackendReject.RevokedSession::class.java) {
            deviceB.handleSecureRpc(revokedPull) { ByteArray(0) }
        }
    }
}
