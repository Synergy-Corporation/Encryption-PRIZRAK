package dev.wirepost.prizrak

import android.app.Application
import android.content.Context
import android.os.Bundle
import android.os.Process
import android.provider.Settings
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Run only through support/android.mjs on a dedicated emulator with fresh synthetic accounts. */
@OptIn(WsspPrototypeV2Only::class)
@RunWith(AndroidJUnit4::class)
class AndroidVaultInstrumentedTest {
    private val messageProfile get() = instrumentedMessageProfile()
    private val args = InstrumentationRegistry.getArguments()
    private val runner = InstrumentationRegistry.getInstrumentation()
    private val context: Context get() = runner.targetContext
    private val slot get() = checkNotNull(args.getString("vaultSlot")).also {
        require(it.matches(Regex("review_[0-9a-f]{24}")))
    }
    private val port get() = checkNotNull(args.getString("wsspTestPort")).toInt()
    private val sender get() = slot + "_a"
    private val receiver get() = slot + "_b"

    @Test
    fun deviceVaultLifecycle() {
        val phase = args.getString("vaultPhase")
        assumeTrue("Run via the isolated vault bridge", phase != null)
        check(context.packageName == "dev.prizrak.wssp.review")
        check(Application.getProcessName() == context.packageName)
        if (phase != "prepare" && phase != "unlink") check(!args.containsKey("wsspTestProfile"))
        when (phase) {
            "prepare" -> prepare()
            "unlink" -> verifyRemoval()
            "before", "after" -> interruptedDelivery(phase)
            "verify" -> {
                verifyAndReply()
                if (args.getString("keepForReboot") != "true") cleanBoth()
            }
            "reboot" -> {
                val before = checkNotNull(args.getString("previousBoot")).toInt()
                check(Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT) > before)
                verifyOffline()
                cleanBoth()
            }
            "tamper" -> checkStorageFailures()
            else -> error("Unknown vault test phase")
        }
    }

    private fun cleanBoth() {
        cleanTestVault(context, sender)
        cleanTestVault(context, receiver)
    }

    private fun freshDevices(linked: Boolean, run: (PrivateMessenger, PrivateMessenger) -> Unit) {
        val input = Base64.decode(checkNotNull(args.getString("wsspTestProfile")), Base64.NO_WRAP)
        check(input.size == 288)
        fun open(name: String, offset: Int): AndroidPrivateDevice {
            val record = input.copyOfRange(offset, offset + 144)
            return try { AndroidPrivateDevice.create(context, name, record, port, primary = offset == 0 || !linked, profile = messageProfile) }
            finally { record.fill(0) }
        }
        try {
            open(sender, 0).use { first ->
                open(receiver, 144).use { second -> run(first.messenger, second.messenger) }
            }
        } finally { input.fill(0) }
    }

    private fun prepare() = freshDevices(linked = false) { a, b ->
        a.trustContact(b.accountCode)
        b.trustContact(a.accountCode)
        repeat(2) { a.send(b.accountCode, "synthetic-" + WsspReviewHandshake.random(32).code()) }
        assertEquals(2, a.messages().size)
        checkEncryptedFiles(sender, a.messages())
    }

    private fun verifyRemoval() {
        freshDevices(linked = true) { primary, companion ->
            val reply = companion.requestLink(primary.createLinkInvitation())
            val route = primary.approveLink(reply.response, reply.comparison)
            companion.finishLink()
            assertTrue(companion.syncEnabled)
            primary.unlink(route)
            assertThrows(IllegalStateException::class.java) { companion.sync() }
            assertTrue(companion.revoked)
            assertFalse(companion.syncEnabled)
        }
        AndroidPrivateDevice.restore(context, receiver, messageProfile).use { removed ->
            assertTrue(removed.messenger.revoked)
            assertThrows(IllegalStateException::class.java) { removed.reconnect(port) }
        }
        AndroidPrivateDevice.vault(context, receiver).use { vault ->
            val state = vault.load()
            assertEquals(0, state.keys.remaining)
            assertTrue(state.enrolment == null && state.unpublished == null)
            assertThrows(IllegalStateException::class.java) { state.keys.signer }
            state.discard()
        }
        cleanBoth()
    }

    /** Kill this test process without closing the endpoint or running any shutdown hook. */
    private fun interrupt(phase: String): Nothing {
        check(args.getString("allowTestProcessExit") == "true")
        runner.sendStatus(2, Bundle().apply { putString("vaultCheckpoint", "$phase-${Process.myPid()}") })
        Process.killProcess(Process.myPid())
        error("Test process remained alive")
    }

    private fun interruptedDelivery(phase: String) {
        var acknowledgements = 0
        lateinit var transport: WsspReviewClient
        val vault = AndroidPrivateDevice.vault(context, receiver)
        val device = PrivateMessenger.restore(vault, messageProfile) { state ->
            val prior = if (phase == "before") 0 else 1
            assertEquals(prior, state.history.size)
            assertEquals(DeviceKeys.CAPACITY - prior, state.keys.remaining)
            val credentials = checkNotNull(state.enrolment)
            transport = ReviewIdentity(credentials, instrumentedEd25519).use {
                WsspReviewClient.connect(it, WsspReviewClient.loopback(port))
            }
            PrivateChannel(transport.route().code()) { frame ->
                val receipt = frame[4].toInt() == 6
                if (receipt && phase == "before") interrupt(phase)
                val response = transport.privateFrame(frame)
                if (receipt) {
                    check(response.contentEquals(byteArrayOf(0)))
                    // First receipt acknowledges the redelivery. Second is a fresh message.
                    if (++acknowledgements == 2) interrupt(phase)
                }
                response
            }
        }
        transport.use { device.use { it.sync() } }
        error("Expected the acknowledgement checkpoint")
    }

    private fun verifyAndReply() {
        AndroidPrivateDevice.restore(context, sender, messageProfile).use { first ->
            AndroidPrivateDevice.restore(context, receiver, messageProfile).use { second ->
                val a = first.messenger
                val b = second.messenger
                assertEquals(2, b.messages().size)
                assertEquals(a.messages(), b.messages())
                checkEncryptedFiles(receiver, b.messages())
                second.reconnect(port)
                assertEquals(0, b.sync())
                b.send(a.accountCode, "synthetic-reply-" + WsspReviewHandshake.random(24).code())
                first.reconnect(port)
                assertEquals(1, a.sync())
                assertEquals(a.messages(), b.messages())
            }
        }
        verifyOffline()
    }

    private fun verifyOffline() {
        AndroidPrivateDevice.restore(context, sender, messageProfile).use { first ->
            AndroidPrivateDevice.restore(context, receiver, messageProfile).use { second ->
                val a = first.messenger
                val b = second.messenger
                val history = b.messages()
                assertEquals(3, history.size)
                assertEquals(3, history.distinctBy { it.id }.size)
                assertEquals(a.messages(), history)
                assertEquals(2, history.count { it.from == a.accountCode && it.to == b.accountCode })
                assertEquals(1, history.count { it.from == b.accountCode && it.to == a.accountCode })
                assertThrows(IllegalStateException::class.java) { b.sync() }
            }
        }
        AndroidPrivateDevice.vault(context, receiver).use { vault ->
            val state = vault.load()
            assertEquals(DeviceKeys.CAPACITY - 2, state.keys.remaining)
            check(state.lastReceipt != null && state.unconfirmed == null)
            state.discard()
        }
    }

    private fun checkEncryptedFiles(name: String, messages: List<PrivateMessage>) {
        val dir = AndroidPrivateDevice.directory(context, name)
        check(dir.canonicalPath.startsWith(context.noBackupFilesDir.canonicalPath + File.separator))
        val files = checkNotNull(dir.listFiles())
        assertEquals(setOf("device.pzv", "device.lock"), files.map { it.name }.toSet())
        for (f in files) {
            val contents = f.readBytes().toString(Charsets.ISO_8859_1)
            for (item in messages) assertFalse(contents.contains(item.text))
        }
        val slots = AndroidVaultKeys(name)
        val key = listOfNotNull(slots.get(0), slots.get(1)).single()
        assertTrue(key.encoded == null)
    }

    private fun checkStorageFailures() {
        val name = slot + "_failure"
        val device = DeviceState(DeviceKeys(WsspReviewHandshake.random(16).code(), messageProfile), null)
        val file = File(AndroidPrivateDevice.directory(context, name), "device.pzv")
        fun open() = AndroidPrivateDevice.vault(context, name)
        open().use { it.save(device) }
        val old = file.readBytes()
        open().use { it.save(it.load()) }
        val newest = file.readBytes()
        val corrupted = newest.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        for (broken in listOf(corrupted, old)) {
            file.writeBytes(broken)
            open().use { vault -> assertThrows(Exception::class.java) { vault.load() } }
            assertTrue(file.readBytes().contentEquals(broken))
        }
        file.writeBytes(newest)
        AndroidVaultKeys(name).retire(newest[4].toInt())
        open().use { vault ->
            assertThrows(IllegalStateException::class.java) { vault.load() }
            assertThrows(IllegalStateException::class.java) { vault.requireNew() }
        }
        device.discard()
        cleanTestVault(context, name)
    }
}

internal fun instrumentedMessageProfile(): MessageProfile =
    when (InstrumentationRegistry.getArguments().getString("messageVersion")) {
        null, "2" -> MessageProfile.HYBRID
        "3" -> MessageProfile.COMPOSITE
        else -> error("Unexpected instrumentation profile")
    }

/** Remove only this harness's disposable test accounts after all assertions pass. */
@OptIn(WsspPrototypeV2Only::class)
internal fun cleanTestVault(context: Context, name: String) {
    require(context.packageName == "dev.prizrak.wssp.review")
    require(name.matches(Regex("review_[0-9a-f]{24}_(a|b|failure|companion)")))
    val directory = AndroidPrivateDevice.directory(context, name)
    val keys = AndroidVaultKeys(name)
    AndroidPrivateDevice.vault(context, name).use {
        keys.retire(0)
        keys.retire(1)
        val image = File(directory, "device.pzv")
        check(image.isFile && image.delete())
    }
    check(File(directory, "device.lock").delete())
    check(directory.delete())
}
