package dev.wirepost.prizrak

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.bouncycastle.jce.provider.BouncyCastleProvider

/** One pair of private aliases per review vault. Never reuse aliases between installations or slots. */
internal class AndroidVaultKeys(private val name: String) : VaultKeys {
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun alias(slot: Int): String {
        require(slot in 0..1)
        return "prizrak.debug.vault.$name.$slot"
    }

    override fun get(slot: Int): SecretKey? = store.getKey(alias(slot), null) as SecretKey?

    override fun create(slot: Int): SecretKey {
        val id = alias(slot)
        check(!store.containsAlias(id)) { "Unexpected active wrapping key" }
        val spec = KeyGenParameterSpec.Builder(id, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(spec)
            generateKey().also { check(it.encoded == null) }
        }
    }

    override fun retire(slot: Int) {
        val id = alias(slot)
        if (store.containsAlias(id)) store.deleteEntry(id)
        check(!store.containsAlias(id)) { "Wrapping key retirement failed" }
    }

    override fun syncDirectory(directory: File) {
        check(directory.isDirectory)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O_MR1) {
            throw UnsupportedOperationException("The vault requires close-on-exec directory handles")
        }
        val fd = Os.open(directory.path, OsConstants.O_RDONLY or OsConstants.O_CLOEXEC or OsConstants.O_NOFOLLOW, 0)
        try { Os.fsync(fd) } finally { Os.close(fd) }
    }
}

/** Android-only local review endpoint. Restore offline, then explicitly start a new loopback handshake. */
@WsspPrototypeV2Only
class AndroidPrivateDevice private constructor(
    val messenger: PrivateMessenger,
    private var transport: WsspReviewClient?,
) : AutoCloseable {
    private var closed = false
    companion object {
        private val provider by lazy { BouncyCastleProvider() }

        internal fun directory(context: Context, slot: String): File {
            require(slot.matches(Regex("[a-z0-9_-]{1,48}")))
            return File(context.noBackupFilesDir, "prizrak/$slot")
        }

        internal fun vault(context: Context, slot: String): DeviceVault =
            DeviceVault.acquire(directory(context, slot), AndroidVaultKeys(slot))

        private fun connect(enrolment: ByteArray, port: Int): WsspReviewClient {
            check(WsspProviderPolicyV2.evaluate(Build.VERSION.SDK_INT, WsspPrototypeV2.runtimeSupport(provider)).isAllowed)
            return ReviewIdentity(enrolment, provider).use { WsspReviewClient.connect(it, WsspReviewClient.loopback(port)) }
        }

        /** Supply a disposable test enrolment only once. The caller owns and clears its input. */
        fun create(
            context: Context, slot: String, enrolment: ByteArray, port: Int, primary: Boolean,
            profile: MessageProfile = MessageProfile.HYBRID,
        ): AndroidPrivateDevice {
            val vault = vault(context, slot)
            var session: WsspReviewClient? = null
            try {
                vault.requireNew()
                session = connect(enrolment, port)
                val messenger = PrivateMessenger.createStored(PrivateChannel.via(session), primary, profile, vault, enrolment)
                return AndroidPrivateDevice(messenger, session)
            } catch (failure: Throwable) {
                vault.close()
                session?.close()
                throw failure
            }
        }

        fun restore(
            context: Context, slot: String, expected: MessageProfile = MessageProfile.HYBRID,
        ): AndroidPrivateDevice {
            val messenger = PrivateMessenger.restore(vault(context, slot), expected) { state ->
                check(state.revoked || state.enrolment != null)
                PrivateChannel(state.keys.route) { error("Connect before exchanging messages") }
            }
            return AndroidPrivateDevice(messenger, null)
        }
    }

    @Synchronized
    fun reconnect(port: Int) {
        check(!closed) { "Device closed" }
        transport?.close()
        transport = null
        val session = messenger.openStoredTransport { connect(it, port) }
        try {
            messenger.reconnect(session)
            transport = session
        } catch (failure: Throwable) {
            session.close()
            throw failure
        }
    }

    @Synchronized
    fun rotateTransport() {
        checkNotNull(transport) { "Connect before rotating transport keys" }.rotate()
    }

    @Synchronized
    override fun close() {
        closed = true
        transport?.close()
        transport = null
        messenger.close()
    }
}
