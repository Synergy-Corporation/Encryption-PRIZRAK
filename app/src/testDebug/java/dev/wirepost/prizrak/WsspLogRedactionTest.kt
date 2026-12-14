package dev.wirepost.prizrak

import org.junit.Assert.assertFalse
import org.junit.Test

class WsspLogRedactionTest {
    @Test
    fun backendRejectMessagesDoNotExposeSensitiveProtocolMaterial() {
        val sensitiveValues = listOf(
            "secret message text",
            "4a4765167c518527042327a07a806af7191f395f4f84e1d141830ffaf0e121a1",
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "00112233445566778899aabbccddeeff",
            "150ed459f2e02d5dec5fc40b08f45564e641b44027aca91fa77a7eaf63113ff5",
            "synthetic-refresh-marker",
            "account-user-id",
        )
        val failures = listOf(
            BackendReject.UnknownSession(),
            BackendReject.RevokedSession(),
            BackendReject.ExpiredSession(),
            BackendReject.UnsupportedVersion(),
            BackendReject.UnsupportedCipherSuite(),
            BackendReject.WrongDirection(),
            BackendReject.UnsupportedContentType(),
            BackendReject.WrongEpoch(),
            BackendReject.InvalidAead(),
            BackendReject.InvalidPlaintextSchema(),
            BackendReject.TimestampOutOfRange(),
            BackendReject.Replay(),
            BackendReject.ReplayTooOld(),
            BackendReject.SequenceGap(),
            BackendReject.IdempotencyMismatch(),
        )

        failures.forEach { failure ->
            val message = failure.message.orEmpty()
            sensitiveValues.forEach { sensitive ->
                assertFalse(
                    "${failure::class.simpleName} leaked sensitive value $sensitive",
                    message.contains(sensitive),
                )
            }
        }
    }
}
