package dev.wirepost.prizrak

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class WsspLocalDbEncryptionPrototypeTest {
    @get:Rule
    val temporaryFolder = TemporaryFolder()

    @Test
    fun fakeWirepostRecordsAreEncryptedAtRestWithoutPlaintextFallback() {
        val db = FakeEncryptedLocalDbPrototype.open(
            directory = temporaryFolder.root.toPath(),
            key = ByteArray(32) { index -> (index + 1).toByte() },
        )
        val records = listOf(
            FakeLocalRecord("message", "m1", "fake message: hello encrypted review"),
            FakeLocalRecord("draft", "d1", "fictional message draft"),
            FakeLocalRecord("sync_cursor", "cursor1", "fake cursor: 0000000000000007"),
            FakeLocalRecord("offline_queue", "q1", "fake queued mutation: update draft"),
        )

        records.forEach { db.put(it.kind, it.id, it.plaintext.toByteArray(StandardCharsets.UTF_8)) }

        records.forEach { record ->
            assertArrayEquals(
                record.plaintext.toByteArray(StandardCharsets.UTF_8),
                db.get(record.kind, record.id),
            )
        }
        val rawDb = String(Files.readAllBytes(db.file), StandardCharsets.ISO_8859_1)
        records.forEach { record ->
            assertFalse("plaintext leaked to fake encrypted DB for ${record.kind}", rawDb.contains(record.plaintext))
        }
        assertTrue("fake local DB must be marked backup-excluded for review", Files.exists(db.backupExclusionMarker))
    }

    @Test
    fun logoutAndRevocationWipeEncryptedFakeStore() {
        val db = FakeEncryptedLocalDbPrototype.open(
            directory = temporaryFolder.root.toPath(),
            key = ByteArray(32) { 7 },
        )
        db.put("message", "m1", "fake message to wipe".toByteArray(StandardCharsets.UTF_8))

        db.wipeForLogoutOrRevocation()

        assertFalse(Files.exists(db.file))
        assertThrows(IllegalStateException::class.java) {
            db.put("message", "m2", "must fail closed".toByteArray(StandardCharsets.UTF_8))
        }
    }

    @Test
    fun missingKeyFailsClosedInsteadOfWritingPlaintext() {
        assertThrows(IllegalStateException::class.java) {
            FakeEncryptedLocalDbPrototype.open(directory = temporaryFolder.root.toPath(), key = null)
        }
    }

    private data class FakeLocalRecord(
        val kind: String,
        val id: String,
        val plaintext: String,
    )

    private class FakeEncryptedLocalDbPrototype private constructor(
        private val key: ByteArray,
        val file: Path,
        val backupExclusionMarker: Path,
    ) {
        private val random = SecureRandom()
        private val records = LinkedHashMap<String, StoredRecord>()
        private var wiped = false

        init {
            Files.write(file, ByteArray(0))
            Files.write(backupExclusionMarker, "excluded-from-backup".toByteArray(StandardCharsets.UTF_8))
        }

        fun put(kind: String, id: String, plaintext: ByteArray) {
            ensureUsable()
            val aad = aad(kind, id)
            val nonce = ByteArray(12).also(random::nextBytes)
            val sealed = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key.copyOf(), "AES"), GCMParameterSpec(128, nonce))
                updateAAD(aad)
                doFinal(plaintext.copyOf())
            }
            records[recordKey(kind, id)] = StoredRecord(nonce = nonce, aad = aad, sealed = sealed)
            appendEncryptedBlob(nonce, sealed)
        }

        fun get(kind: String, id: String): ByteArray {
            ensureUsable()
            val stored = records.getValue(recordKey(kind, id))
            return Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key.copyOf(), "AES"), GCMParameterSpec(128, stored.nonce))
                updateAAD(stored.aad)
                doFinal(stored.sealed)
            }
        }

        fun wipeForLogoutOrRevocation() {
            wiped = true
            key.fill(0)
            records.clear()
            Files.deleteIfExists(file)
            Files.deleteIfExists(backupExclusionMarker)
        }

        private fun appendEncryptedBlob(nonce: ByteArray, sealed: ByteArray) {
            val blob = ByteBuffer.allocate(Int.SIZE_BYTES + nonce.size + Int.SIZE_BYTES + sealed.size)
                .putInt(nonce.size)
                .put(nonce)
                .putInt(sealed.size)
                .put(sealed)
                .array()
            Files.write(file, Files.readAllBytes(file) + blob)
        }

        private fun ensureUsable() {
            check(!wiped) { "local DB key unavailable; discard session and fail closed" }
        }

        private fun recordKey(kind: String, id: String): String = "$kind:$id"

        private fun aad(kind: String, id: String): ByteArray =
            "$kind\u0000$id".toByteArray(StandardCharsets.UTF_8)

        private data class StoredRecord(
            val nonce: ByteArray,
            val aad: ByteArray,
            val sealed: ByteArray,
        )

        companion object {
            fun open(directory: Path, key: ByteArray?): FakeEncryptedLocalDbPrototype {
                check(key != null && key.size == 32) { "local DB key required; no plaintext fallback" }
                return FakeEncryptedLocalDbPrototype(
                    key = key.copyOf(),
                    file = directory.resolve("wssp-fake-local.db"),
                    backupExclusionMarker = directory.resolve("wssp-fake-local.db.nobackup"),
                )
            }
        }
    }
}
