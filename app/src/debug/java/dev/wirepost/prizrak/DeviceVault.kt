package dev.wirepost.prizrak

import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Only the non-exportable wrapping keys live in Android Keystore. Tests use disposable in-memory keys. */
internal interface VaultKeys {
    fun get(slot: Int): SecretKey?
    fun create(slot: Int): SecretKey
    fun retire(slot: Int)
    fun syncDirectory(directory: File)
}

/**
 * One writer and one atomic, authenticated image per device. The inactive Keystore slot
 * protects the next image. Retire the prior wrapping key before any external side effect.
 */
internal class DeviceVault private constructor(
    private val directory: File,
    private val keys: VaultKeys,
    private val lock: RandomAccessFile,
) : AutoCloseable {
    private val file = File(directory, "device.pzv")
    private val staging = File(directory, "device.new")
    private var active = -1
    private var closed = false

    companion object {
        private const val HEADER = 5 // PZV1 and wrapping-key slot
        private const val IV = 12
        private const val TAG = 16
        private const val WRAPPED = IV + 32 + TAG
        private const val OVERHEAD = HEADER + WRAPPED + IV + TAG
        // 18 MiB of history, up to 1,025 composite rosters and bounded retry state.
        const val MAX_STATE_BYTES = 36 * 1024 * 1024

        fun acquire(directory: File, keys: VaultKeys): DeviceVault {
            check(directory.isDirectory || directory.mkdirs()) { "Vault directory unavailable" }
            val handle = RandomAccessFile(File(directory, "device.lock"), "rw")
            try {
                checkNotNull(handle.channel.tryLock()) { "Vault already in use" }
                return DeviceVault(directory, keys, handle)
            } catch (failure: Throwable) {
                handle.close()
                throw failure
            }
        }
    }

    fun requireNew() {
        check(!closed && active == -1 && !file.exists() && !staging.exists() &&
            keys.get(0) == null && keys.get(1) == null) { "Existing or incomplete vault. Restore required." }
    }

    fun load(): DeviceState {
        check(!closed && active == -1)
        check(file.isFile && file.length() in (OVERHEAD + 1L)..(OVERHEAD + MAX_STATE_BYTES).toLong()) {
            "Missing or invalid vault"
        }
        val sealed = file.readBytes()
        val header = sealed.copyOf(HEADER)
        val slot = header.last().toInt()
        require(header.copyOf(4).contentEquals("PZV1".toByteArray()) && slot in 0..1)
        val wrappingKey = checkNotNull(keys.get(slot)) { "Missing device key" }
        val dek = open(wrappingKey, header, sealed, HEADER, WRAPPED)
        val state = try {
            require(dek.size == 32)
            val offset = HEADER + WRAPPED
            val bytes = open(SecretKeySpec(dek, "AES"), header, sealed, offset, sealed.size - offset)
            try { DeviceState.decode(bytes) } finally { bytes.fill(0) }
        } finally { dek.fill(0) }
        // A crash can leave an unused staging key or the previous generation's key.
        // Never try the other slot to recover an unreadable or rolled-back image.
        keys.retire(1 - slot)
        active = slot
        return state
    }

    fun save(state: DeviceState) {
        check(!closed)
        if (active < 0) requireNew()
        val next = if (active == 0) 1 else 0
        val header = "PZV1".toByteArray() + next.toByte()
        val plain = state.encode()
        val dek = ByteArray(32)
        try {
            SecureRandom().nextBytes(dek)
            val wrapped = seal(keys.create(next), header, dek)
            val payload = seal(SecretKeySpec(dek, "AES"), header, plain)
            FileOutputStream(staging).use {
                it.write(header)
                it.write(wrapped)
                it.write(payload)
                it.fd.sync()
            }
            Files.move(staging.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            keys.syncDirectory(directory)
            if (active >= 0) keys.retire(active)
            active = next
        } finally {
            dek.fill(0)
            plain.fill(0)
        }
    }

    private fun seal(key: SecretKey, header: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(header)
        val iv = cipher.iv
        check(iv.size == IV)
        return iv + cipher.doFinal(data).also { check(it.size == data.size + TAG) }
    }

    private fun open(key: SecretKey, header: ByteArray, data: ByteArray, start: Int, length: Int): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, start, IV))
        cipher.updateAAD(header)
        return cipher.doFinal(data, start + IV, length - IV)
    }

    override fun close() {
        if (!closed) {
            closed = true
            lock.close()
        }
    }
}
