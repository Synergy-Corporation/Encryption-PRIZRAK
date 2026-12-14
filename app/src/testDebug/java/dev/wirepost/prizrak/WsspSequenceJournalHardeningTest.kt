package dev.wirepost.prizrak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * Test-only crash model for the AES-GCM nonce invariant. Production still needs
 * a real encrypted, transactional Android session store before WSSP can carry
 * user data.
 */
class WsspSequenceJournalHardeningTest {
    @Test
    fun reservationAdvancesDurableStateBeforeSendAndSurvivesCrash() {
        val persisted = InMemoryPersistedSequenceState(nextSeq = 1, lastReservedSeq = 0)
        val journal = CrashSafeSequenceJournalHarness(persisted)

        assertEquals(1L, journal.reserveNextSeq())

        val afterCrash = journal.simulateCrashResume()
        assertEquals(2L, afterCrash.reserveNextSeq())
        assertEquals(3L, afterCrash.simulateCrashResume().reserveNextSeq())
    }

    @Test
    fun missingCorruptOrRolledBackStateRequiresSessionDiscard() {
        assertThrows(SessionDiscardRequired::class.java) {
            CrashSafeSequenceJournalHarness(persisted = null).reserveNextSeq()
        }
        assertThrows(SessionDiscardRequired::class.java) {
            CrashSafeSequenceJournalHarness(
                InMemoryPersistedSequenceState(nextSeq = 0, lastReservedSeq = 0),
            ).reserveNextSeq()
        }
        assertThrows(SessionDiscardRequired::class.java) {
            CrashSafeSequenceJournalHarness(
                InMemoryPersistedSequenceState(nextSeq = 7, lastReservedSeq = 7),
            ).reserveNextSeq()
        }
    }

    @Test
    fun uncertainCommitStateRequiresRehandshakeInsteadOfSeqReuse() {
        val persisted = InMemoryPersistedSequenceState(nextSeq = 4, lastReservedSeq = 3)
        val journal = CrashSafeSequenceJournalHarness(persisted)

        journal.markCommitUncertain()

        assertThrows(SessionDiscardRequired::class.java) {
            journal.simulateCrashResume().reserveNextSeq()
        }
    }

    private class CrashSafeSequenceJournalHarness(
        private val persisted: InMemoryPersistedSequenceState?,
    ) {
        fun reserveNextSeq(): Long {
            val state = persisted ?: throw SessionDiscardRequired()
            if (state.commitUncertain || state.nextSeq <= 0 || state.nextSeq <= state.lastReservedSeq) {
                throw SessionDiscardRequired()
            }

            val reserved = state.nextSeq
            state.lastReservedSeq = reserved
            state.nextSeq = reserved + 1
            return reserved
        }

        fun markCommitUncertain() {
            persisted?.commitUncertain = true
        }

        fun simulateCrashResume(): CrashSafeSequenceJournalHarness =
            CrashSafeSequenceJournalHarness(persisted?.copy())
    }

    private data class InMemoryPersistedSequenceState(
        var nextSeq: Long,
        var lastReservedSeq: Long,
        var commitUncertain: Boolean = false,
    )

    private class SessionDiscardRequired : RuntimeException("discard WSSP session and re-handshake")
}
