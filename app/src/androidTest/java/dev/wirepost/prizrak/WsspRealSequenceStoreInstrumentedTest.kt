package dev.wirepost.prizrak

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented, test-only encrypted journal for the WSSP sequence invariant.
 *
 * This is not production storage. It exists so reviewers can run real Android
 * crash/rollback/corruption checks before any production session store exists.
 */
@RunWith(AndroidJUnit4::class)
class WsspRealSequenceStoreInstrumentedTest {
    private lateinit var context: Context
    private lateinit var journalFile: File

    @Before
    fun setUp() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        journalFile = File(context.noBackupFilesDir, "wssp-sequence-journal-test.bin")
        if (rebootPhase() != REBOOT_PHASE_VERIFY) {
            deleteKey()
            journalFile.delete()
            prefs().edit().clear().commit()
        }
    }

    @After
    fun tearDown() {
        if (rebootPhase() != REBOOT_PHASE_PREPARE) {
            journalFile.delete()
            prefs().edit().clear().commit()
            deleteKey()
        }
    }

    @Test
    fun durableAdvanceBeforeSendSurvivesStoreRecreation() {
        val store = EncryptedSequenceJournalStore(context, journalFile)
        store.createNewSessionForTest()

        assertEquals(1L, store.reserveNextSeq())
        assertEquals(2L, EncryptedSequenceJournalStore(context, journalFile).reserveNextSeq())
        assertEquals(3L, EncryptedSequenceJournalStore(context, journalFile).reserveNextSeq())
    }

    @Test
    fun simultaneousReservationsAcrossInstancesAreUnique() {
        EncryptedSequenceJournalStore(context, journalFile).createNewSessionForTest()
        val ready = CountDownLatch(4)
        val start = CountDownLatch(1)
        val workers = Executors.newFixedThreadPool(4)
        try {
            val reservations = List(4) {
                workers.submit<Long> {
                    val store = EncryptedSequenceJournalStore(context, journalFile)
                    ready.countDown()
                    check(start.await(20, TimeUnit.SECONDS))
                    store.reserveNextSeq()
                }
            }
            assertTrue(ready.await(20, TimeUnit.SECONDS))
            start.countDown()
            assertEquals(listOf(1L, 2L, 3L, 4L), reservations.map { it.get(30, TimeUnit.SECONDS) }.sorted())
            assertEquals(5L, EncryptedSequenceJournalStore(context, journalFile).reserveNextSeq())
        } finally {
            start.countDown()
            workers.shutdownNow()
        }
    }

    @Test
    fun encryptedJournalDoesNotStoreSequenceNumbersInPlaintext() {
        val store = EncryptedSequenceJournalStore(context, journalFile)
        store.createNewSessionForTest()

        store.reserveNextSeq()

        val bytes = journalFile.readBytes()
        assertFalse(bytes.windowedPlainLongContains(1L))
        assertFalse(bytes.windowedPlainLongContains(2L))
    }

    @Test
    fun corruptJournalForcesSessionDiscardAndRehandshake() {
        val store = EncryptedSequenceJournalStore(context, journalFile)
        store.createNewSessionForTest()
        store.reserveNextSeq()

        store.corruptJournalForTest()

        assertThrows(SequenceSessionDiscardRequired::class.java) {
            EncryptedSequenceJournalStore(context, journalFile).reserveNextSeq()
        }
    }

    @Test
    fun journalRollbackForcesSessionDiscardAndRehandshake() {
        val store = EncryptedSequenceJournalStore(context, journalFile)
        store.createNewSessionForTest()
        store.reserveNextSeq()
        val oldSnapshot = store.snapshotJournalForTest()
        store.reserveNextSeq()

        store.restoreJournalForTest(oldSnapshot)

        assertThrows(SequenceSessionDiscardRequired::class.java) {
            EncryptedSequenceJournalStore(context, journalFile).reserveNextSeq()
        }
    }

    @Test
    fun uncertainCommitStateForcesSessionDiscardAndRehandshake() {
        val store = EncryptedSequenceJournalStore(context, journalFile)
        store.createNewSessionForTest()
        store.reserveNextSeq()

        store.markUncertainForTest()

        assertThrows(SequenceSessionDiscardRequired::class.java) {
            EncryptedSequenceJournalStore(context, journalFile).reserveNextSeq()
        }
    }

    @Test
    fun logoutCleanupMakesExistingSessionStateUnavailable() {
        val store = EncryptedSequenceJournalStore(context, journalFile)
        store.createNewSessionForTest()
        store.reserveNextSeq()

        store.clearForLogoutOrRevocation()

        assertThrows(SequenceSessionDiscardRequired::class.java) {
            EncryptedSequenceJournalStore(context, journalFile).reserveNextSeq()
        }
    }

    @Test
    fun rebootOrInstrumentationProcessDeathPhasePreservesSequenceSafety() {
        val phase = rebootPhase()
        assumeTrue(
            "Run with -e wsspRebootPhase prepare, reboot/kill process, then -e wsspRebootPhase verify",
            phase == REBOOT_PHASE_PREPARE || phase == REBOOT_PHASE_VERIFY,
        )

        val store = EncryptedSequenceJournalStore(context, journalFile)
        if (phase == REBOOT_PHASE_PREPARE) {
            store.createNewSessionForTest()
            assertEquals(1L, store.reserveNextSeq())
            assertTrue(prefs().edit().putInt(PREPARE_PID, android.os.Process.myPid()).commit())
        } else {
            val previous = prefs().getInt(PREPARE_PID, -1)
            assertTrue(previous > 0)
            assertNotEquals(previous, android.os.Process.myPid())
            assertEquals(2L, store.reserveNextSeq())
        }
    }

    private fun prefs() =
        context.getSharedPreferences("wssp-sequence-journal-test", Context.MODE_PRIVATE)

    private fun rebootPhase(): String? =
        InstrumentationRegistry.getArguments().getString(REBOOT_PHASE_ARG)

    private fun deleteKey() {
        runCatching {
            KeyStore.getInstance(ANDROID_KEYSTORE).apply {
                load(null)
                deleteEntry(KEY_ALIAS)
            }
        }
    }

    private class EncryptedSequenceJournalStore(
        private val context: Context,
        private val file: File,
    ) {
        fun createNewSessionForTest() {
            if (file.exists()) throw SequenceSessionDiscardRequired()
            writeState(
                SequenceJournalState(
                    nextSeq = 1,
                    lastReservedSeq = 0,
                    rollbackCounter = 0,
                    uncertain = false,
                ),
            )
        }

        // A lock on this instance would not protect two stores opening the same file.
        // This prototype assumes a single writer process.
        fun reserveNextSeq(): Long = synchronized(reservationLock) {
            val state = loadState()
            if (state.uncertain || state.nextSeq <= 0 || state.nextSeq == Long.MAX_VALUE ||
                state.nextSeq != state.lastReservedSeq + 1) {
                throw SequenceSessionDiscardRequired()
            }

            val reserved = state.nextSeq
            writeState(
                state.copy(
                    nextSeq = reserved + 1,
                    lastReservedSeq = reserved,
                    uncertain = false,
                ),
            )
            reserved
        }

        fun markUncertainForTest() {
            writeState(loadState().copy(uncertain = true))
        }

        fun corruptJournalForTest() {
            val bytes = file.readBytes()
            bytes[bytes.lastIndex] = (bytes.last().toInt() xor 0x01).toByte()
            file.writeBytes(bytes)
        }

        fun snapshotJournalForTest(): ByteArray = file.readBytes()

        fun restoreJournalForTest(snapshot: ByteArray) {
            file.writeBytes(snapshot.copyOf())
        }

        fun clearForLogoutOrRevocation() {
            file.delete()
            prefs().edit().clear().commit()
            KeyStore.getInstance(ANDROID_KEYSTORE).apply {
                load(null)
                deleteEntry(KEY_ALIAS)
            }
        }

        private fun loadState(): SequenceJournalState {
            if (!file.isFile) throw SequenceSessionDiscardRequired()

            val record = file.readBytes()
            if (record.size < RECORD_HEADER_SIZE + GCM_TAG_SIZE_BYTES) {
                throw SequenceSessionDiscardRequired()
            }

            val buffer = ByteBuffer.wrap(record).order(ByteOrder.BIG_ENDIAN)
            val magic = ByteArray(MAGIC.size).also(buffer::get)
            if (!magic.contentEquals(MAGIC)) throw SequenceSessionDiscardRequired()

            val nonce = ByteArray(GCM_NONCE_SIZE_BYTES).also(buffer::get)
            val ciphertextWithTag = ByteArray(buffer.remaining()).also(buffer::get)
            val plaintext = try {
                Cipher.getInstance(AES_GCM).run {
                    init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_SIZE_BITS, nonce))
                    doFinal(ciphertextWithTag)
                }
            } catch (failure: Exception) {
                throw SequenceSessionDiscardRequired()
            }
            val state = SequenceJournalState.decode(plaintext)
            if (state.rollbackCounter != rollbackCounter()) throw SequenceSessionDiscardRequired()
            return state
        }

        private fun writeState(state: SequenceJournalState) {
            val nextRollbackCounter = rollbackCounter() + 1
            if (!prefs().edit().putLong(ROLLBACK_COUNTER_KEY, nextRollbackCounter).commit()) {
                throw SequenceSessionDiscardRequired()
            }

            val stateToPersist = state.copy(rollbackCounter = nextRollbackCounter)
            val cipher = Cipher.getInstance(AES_GCM).apply {
                init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            }
            val ciphertextWithTag = cipher.doFinal(stateToPersist.encode())
            val nonce = cipher.iv ?: throw SequenceSessionDiscardRequired()
            if (nonce.size != GCM_NONCE_SIZE_BYTES) throw SequenceSessionDiscardRequired()
            val record = ByteBuffer.allocate(MAGIC.size + nonce.size + ciphertextWithTag.size)
                .order(ByteOrder.BIG_ENDIAN)
                .put(MAGIC)
                .put(nonce)
                .put(ciphertextWithTag)
                .array()
            val tmp = File(file.parentFile, "${file.name}.tmp")
            tmp.outputStream().use {
                it.write(record)
                it.fd.sync()
            }
            if (!tmp.renameTo(file)) {
                tmp.delete()
                throw SequenceSessionDiscardRequired()
            }
        }

        private fun getOrCreateKey(): SecretKey {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .setKeySize(256)
                .build()
            generator.init(spec)
            return generator.generateKey()
        }

        private fun prefs() =
            context.getSharedPreferences("wssp-sequence-journal-test", Context.MODE_PRIVATE)

        private fun rollbackCounter(): Long =
            prefs().getLong(ROLLBACK_COUNTER_KEY, 0L)
    }

    private data class SequenceJournalState(
        val nextSeq: Long,
        val lastReservedSeq: Long,
        val rollbackCounter: Long,
        val uncertain: Boolean,
    ) {
        fun encode(): ByteArray =
            ByteBuffer.allocate(STATE_SIZE_BYTES)
                .order(ByteOrder.BIG_ENDIAN)
                .putLong(nextSeq)
                .putLong(lastReservedSeq)
                .putLong(rollbackCounter)
                .put(if (uncertain) 1.toByte() else 0.toByte())
                .array()

        companion object {
            fun decode(bytes: ByteArray): SequenceJournalState {
                if (bytes.size != STATE_SIZE_BYTES) throw SequenceSessionDiscardRequired()

                val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
                return SequenceJournalState(
                    nextSeq = buffer.long,
                    lastReservedSeq = buffer.long,
                    rollbackCounter = buffer.long,
                    uncertain = when (val raw = buffer.get().toInt()) {
                        0 -> false
                        1 -> true
                        else -> throw SequenceSessionDiscardRequired()
                    },
                )
            }
        }
    }

    private fun ByteArray.windowedPlainLongContains(value: Long): Boolean {
        if (size < Long.SIZE_BYTES) return false
        return asSequence()
            .windowed(size = Long.SIZE_BYTES, step = 1)
            .any { window ->
                ByteBuffer.wrap(ByteArray(Long.SIZE_BYTES) { index -> window[index] })
                    .order(ByteOrder.BIG_ENDIAN)
                    .long == value
            }
    }

    private class SequenceSessionDiscardRequired : RuntimeException("discard WSSP session and re-handshake")

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val AES_GCM = "AES/GCM/NoPadding"
        const val KEY_ALIAS = "wirepost_wssp_sequence_journal_test"
        const val ROLLBACK_COUNTER_KEY = "rollback_counter"
        const val REBOOT_PHASE_ARG = "wsspRebootPhase"
        const val REBOOT_PHASE_PREPARE = "prepare"
        const val REBOOT_PHASE_VERIFY = "verify"
        const val PREPARE_PID = "prepare_pid"
        val reservationLock = Any()
        const val GCM_NONCE_SIZE_BYTES = 12
        const val GCM_TAG_SIZE_BYTES = 16
        const val GCM_TAG_SIZE_BITS = GCM_TAG_SIZE_BYTES * 8
        const val STATE_SIZE_BYTES = Long.SIZE_BYTES + Long.SIZE_BYTES + Long.SIZE_BYTES + 1
        const val RECORD_HEADER_SIZE = 4 + GCM_NONCE_SIZE_BYTES
        val MAGIC: ByteArray = byteArrayOf(0x53, 0x53, 0x4a, 0x31) // "SSJ1"
    }
}
