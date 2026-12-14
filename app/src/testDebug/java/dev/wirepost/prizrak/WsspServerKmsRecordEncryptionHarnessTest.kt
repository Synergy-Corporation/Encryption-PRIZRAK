package dev.wirepost.prizrak

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Isolated metadata storage test. The relay never receives private message text. */
class WsspServerKmsRecordEncryptionHarnessTest {
    @Test
    fun recordEncryptionDecryptsOnlyWithMatchingKeyVersionAndAad() {
        val kms = FakeKmsHarness().apply { addKey(version = 1, key = ByteArray(32) { 0x11 }) }
        val records = FakeServerRecordCrypto(kms)
        val context = RecordContext(table = "delivery_metadata", accountId = "acct-a", recordId = "msg-1", keyVersion = 1)
        val plaintext = "fake relay metadata for storage tests".toByteArray(StandardCharsets.UTF_8)

        val encrypted = records.encrypt(context, plaintext)

        assertArrayEquals(plaintext, records.decrypt(context, encrypted))
        assertFalse(String(encrypted.ciphertextAndTag, StandardCharsets.ISO_8859_1).contains("fake relay metadata"))
        assertThrows(AEADBadTagException::class.java) {
            records.decrypt(context.copy(accountId = "acct-b"), encrypted)
        }
        assertThrows(AEADBadTagException::class.java) {
            records.decrypt(context.copy(table = "device_rosters"), encrypted)
        }
        assertThrows(IllegalStateException::class.java) {
            records.decrypt(context.copy(keyVersion = 2), encrypted.copy(keyVersion = 2))
        }
    }

    @Test
    fun kmsOutageFailsClosedForRecordAndBackupEncryption() {
        val kms = FakeKmsHarness().apply {
            addKey(version = 1, key = ByteArray(32) { 0x22 })
            outage = true
        }
        val records = FakeServerRecordCrypto(kms)
        val context = RecordContext(table = "delivery_metadata", accountId = "acct-a", recordId = "msg-1", keyVersion = 1)

        assertThrows(KmsUnavailable::class.java) {
            records.encrypt(context, "must not write plaintext".toByteArray())
        }
        assertThrows(KmsUnavailable::class.java) {
            records.encryptBackup(backupKeyVersion = 1, backupScope = "nightly", plaintext = "backup".toByteArray())
        }
    }

    @Test
    fun backupEncryptionDoesNotExposePlaintextAndRequiresMatchingScope() {
        val kms = FakeKmsHarness().apply { addKey(version = 7, key = ByteArray(32) { 0x33 }) }
        val records = FakeServerRecordCrypto(kms)

        val backup = records.encryptBackup(
            backupKeyVersion = 7,
            backupScope = "nightly-users",
            plaintext = "fake encrypted backup blob".toByteArray(StandardCharsets.UTF_8),
        )

        assertFalse(String(backup.ciphertextAndTag, StandardCharsets.ISO_8859_1).contains("backup blob"))
        assertArrayEquals(
            "fake encrypted backup blob".toByteArray(StandardCharsets.UTF_8),
            records.decryptBackup(backupScope = "nightly-users", backup),
        )
        assertThrows(AEADBadTagException::class.java) {
            records.decryptBackup(backupScope = "wrong-scope", backup)
        }
    }

    private data class RecordContext(
        val table: String,
        val accountId: String,
        val recordId: String,
        val keyVersion: Int,
    )

    private data class EncryptedRecord(
        val keyVersion: Int,
        val nonce: ByteArray,
        val ciphertextAndTag: ByteArray,
    )

    private data class EncryptedBackup(
        val backupKeyVersion: Int,
        val backupScope: String,
        val nonce: ByteArray,
        val ciphertextAndTag: ByteArray,
        val integrityManifest: ByteArray,
    )

    private class FakeServerRecordCrypto(
        private val kms: FakeKmsHarness,
    ) {
        private val random = SecureRandom()

        fun encrypt(context: RecordContext, plaintext: ByteArray): EncryptedRecord {
            val nonce = ByteArray(12).also(random::nextBytes)
            val sealed = seal(kms.unwrap(context.keyVersion), nonce, recordAad(context), plaintext)
            return EncryptedRecord(context.keyVersion, nonce, sealed)
        }

        fun decrypt(context: RecordContext, record: EncryptedRecord): ByteArray {
            check(context.keyVersion == record.keyVersion) { "record key version mismatch" }
            return open(kms.unwrap(record.keyVersion), record.nonce, recordAad(context), record.ciphertextAndTag)
        }

        fun encryptBackup(backupKeyVersion: Int, backupScope: String, plaintext: ByteArray): EncryptedBackup {
            val nonce = ByteArray(12).also(random::nextBytes)
            val aad = "backup\u0000$backupScope\u0000$backupKeyVersion".toByteArray(StandardCharsets.UTF_8)
            val sealed = seal(kms.unwrap(backupKeyVersion), nonce, aad, plaintext)
            return EncryptedBackup(
                backupKeyVersion = backupKeyVersion,
                backupScope = backupScope,
                nonce = nonce,
                ciphertextAndTag = sealed,
                integrityManifest = aad.copyOf(),
            )
        }

        fun decryptBackup(backupScope: String, backup: EncryptedBackup): ByteArray {
            val aad = "backup\u0000$backupScope\u0000${backup.backupKeyVersion}".toByteArray(StandardCharsets.UTF_8)
            return open(kms.unwrap(backup.backupKeyVersion), backup.nonce, aad, backup.ciphertextAndTag)
        }

        private fun recordAad(context: RecordContext): ByteArray =
            listOf(context.table, context.accountId, context.recordId, context.keyVersion.toString())
                .joinToString(separator = "\u0000")
                .toByteArray(StandardCharsets.UTF_8)

        private fun seal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray =
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key.copyOf(), "AES"), GCMParameterSpec(128, nonce))
                updateAAD(aad)
                doFinal(plaintext.copyOf())
            }

        private fun open(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertextAndTag: ByteArray): ByteArray =
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, SecretKeySpec(key.copyOf(), "AES"), GCMParameterSpec(128, nonce))
                updateAAD(aad)
                doFinal(ciphertextAndTag.copyOf())
            }
    }

    private class FakeKmsHarness {
        private val keys = LinkedHashMap<Int, ByteArray>()
        var outage = false

        fun addKey(version: Int, key: ByteArray) {
            require(key.size == 32) { "fake KMS keys must be AES-256" }
            keys[version] = key.copyOf()
        }

        fun unwrap(version: Int): ByteArray {
            if (outage) throw KmsUnavailable()
            return keys[version]?.copyOf() ?: error("missing KMS key version")
        }
    }

    private class KmsUnavailable : RuntimeException("KMS unavailable; fail closed")
}
