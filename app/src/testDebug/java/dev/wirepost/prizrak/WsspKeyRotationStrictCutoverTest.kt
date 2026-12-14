package dev.wirepost.prizrak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class WsspKeyRotationStrictCutoverTest {
    @Test
    fun strictCutoverRejectsOldEpochImmediatelyAfterSuccessfulRekey() {
        val session = StrictCutoverSession(epoch = 0)

        assertEquals(1L, session.reserveClientSeq(epoch = 0))
        session.completeRekey(newEpoch = 1)

        assertThrows(OldEpochRejected::class.java) {
            session.reserveClientSeq(epoch = 0)
        }
        assertEquals(1L, session.reserveClientSeq(epoch = 1))
    }

    @Test
    fun failedRekeyDoesNotResetSequenceOrEpoch() {
        val session = StrictCutoverSession(epoch = 0)

        assertEquals(1L, session.reserveClientSeq(epoch = 0))
        session.failRekey()

        assertEquals(0, session.epoch)
        assertEquals(2L, session.reserveClientSeq(epoch = 0))
    }

    @Test
    fun duplicateOrRollbackEpochTransitionFailsClosed() {
        val session = StrictCutoverSession(epoch = 2)

        assertThrows(InvalidEpochTransition::class.java) {
            session.completeRekey(newEpoch = 2)
        }
        assertThrows(InvalidEpochTransition::class.java) {
            session.completeRekey(newEpoch = 1)
        }
        session.completeRekey(newEpoch = 3)
        assertEquals(1L, session.reserveClientSeq(epoch = 3))
    }

    private class StrictCutoverSession(
        var epoch: Int,
    ) {
        private var nextClientSeq = 1L

        fun reserveClientSeq(epoch: Int): Long {
            if (epoch < this.epoch) throw OldEpochRejected()
            if (epoch > this.epoch) throw InvalidEpochTransition()
            return nextClientSeq++
        }

        fun completeRekey(newEpoch: Int) {
            if (newEpoch != epoch + 1) throw InvalidEpochTransition()
            epoch = newEpoch
            nextClientSeq = 1
        }

        fun failRekey() {
            // Failed rekeys must not reset counters or advance epoch.
        }
    }

    private class OldEpochRejected : RuntimeException("old epoch rejected after strict cutover")
    private class InvalidEpochTransition : RuntimeException("invalid epoch transition")
}
