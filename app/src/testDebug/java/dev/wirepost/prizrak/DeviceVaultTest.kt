package dev.wirepost.prizrak

import java.io.File
import java.io.IOException
import java.nio.channels.OverlappingFileLockException
import java.security.SecureRandom
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Host tests keep simulated wrapping keys in memory. Android tests exercise the actual Keystore. */
@OptIn(WsspPrototypeV2Only::class)
class DeviceVaultTest {
    @get:Rule val temp = TemporaryFolder()

    private class Slots : VaultKeys {
        val keys = mutableMapOf<Int, SecretKey>()
        var failCreate = false
        var failSync = false
        override fun get(slot: Int) = keys[slot]
        override fun create(slot: Int): SecretKey {
            check(!keys.containsKey(slot))
            if (failCreate) throw IOException("Simulated storage failure")
            val raw = ByteArray(32).also(SecureRandom()::nextBytes)
            return SecretKeySpec(raw, "AES").also { raw.fill(0); keys[slot] = it }
        }
        override fun retire(slot: Int) { keys.remove(slot) }
        override fun syncDirectory(directory: File) {
            if (failSync) throw IOException("Simulated interruption after rename")
        }
    }

    private inner class Device(
        val index: Int, val profiles: ByteArray, val http: (String, ByteArray) -> ByteArray,
        val profile: MessageProfile,
    ) : AutoCloseable {
        val slots = Slots()
        val directory = temp.newFolder()
        val file = File(directory, "device.pzv")
        val traffic = mutableListOf<ByteArray>()
        var before: (Int, ByteArray) -> Unit = { _, _ -> }
        var after: (Int, ByteArray) -> ByteArray = { _, response -> response }
        lateinit var client: PrivateMessenger
        private lateinit var transport: WsspReviewClient

        fun vault() = DeviceVault.acquire(directory, slots)

        fun channel(): PrivateChannel {
            if (::transport.isInitialized) transport.close()
            transport = ReviewIdentity(profiles.copyOfRange(144 * index, 144 * (index + 1))).use {
                WsspReviewClient.connect(it, http)
            }
            return PrivateChannel(transport.route().code()) { frame ->
                val op = frame[4].toInt()
                traffic.add(frame.copyOf())
                before(op, frame)
                after(op, transport.privateFrame(frame))
            }
        }

        fun start(primary: Boolean = true): PrivateMessenger {
            client = PrivateMessenger.createStored(channel(), primary, profile, vault())
            return client
        }

        fun stop() {
            if (::client.isInitialized) client.close()
            if (::transport.isInitialized) transport.close()
        }

        fun restart(): PrivateMessenger {
            stop()
            before = { _, _ -> }
            after = { _, response -> response }
            client = PrivateMessenger.restore(vault(), profile) { channel() }
            return client
        }

        fun sent(op: Int) = traffic.filter { it[4].toInt() == op }
        override fun close() = stop()
    }

    private fun scenario(profile: MessageProfile = MessageProfile.HYBRID, block: (Device, Device, Device) -> Unit) =
        withReviewService(privateMode = true) { profiles, http ->
            val devices = List(3) { Device(it, profiles, http, profile) }
            try {
                block(devices[0], devices[1], devices[2])
            } finally {
                devices.forEach { it.close() }
            }
        }

    private fun connect(a: Device, b: Device) {
        val alice = a.start()
        val bob = b.start()
        alice.trustContact(bob.accountCode)
        bob.trustContact(alice.accountCode)
    }

    @Test
    fun lostSubmissionReplyRetriesExactCiphertextAndRetainsVerifiedContacts() = pendingSend(MessageProfile.HYBRID)

    @Test
    fun compositeRetryPreservesBothSignaturesAndNeverResignsTheAcceptedBatch() = pendingSend(MessageProfile.COMPOSITE)

    private fun pendingSend(profile: MessageProfile) = scenario(profile) { a, b, _ ->
        connect(a, b)
        val account = a.client.accountCode
        val recipient = b.client.accountCode
        val marker = "synthetic encrypted draft, never write cleartext 7398"
        a.after = { op, bytes -> if (op == 4) throw IOException("Lost reply") else bytes }
        assertThrows(IOException::class.java) { a.client.send(recipient, marker) }
        assertTrue(a.client.hasUnconfirmedSend)
        assertFalse(a.file.readBytes().toString(Charsets.ISO_8859_1).contains(marker))
        val restored = a.restart()
        assertEquals(account, restored.accountCode)
        assertTrue(restored.hasUnconfirmedSend)
        val id = restored.retryPending()
        assertArrayEquals(a.sent(4).first(), a.sent(4).last())
        assertEquals(1, b.restart().sync())
        assertEquals(id, b.client.messages().single().id)
        assertEquals(marker, b.restart().messages().single().text)
        assertEquals(id, a.restart().messages().single().id)
        assertFalse(a.client.hasUnconfirmedSend)
        a.client.send(recipient, "contact trust survived")
        assertEquals(1, b.client.sync())
        assertTrue(a.traffic.none { it.toString(Charsets.ISO_8859_1).contains(marker) })
        b.stop() // Windows locks the writer's lock file against readers too.
        assertTrue(b.directory.listFiles()!!.all { !it.readBytes().toString(Charsets.ISO_8859_1).contains(marker) })
    }

    @Test
    fun interruptionBeforeAndAfterAcknowledgementNeverDuplicatesOrReusesAKey() = scenario { a, b, _ ->
        connect(a, b)
        for (index in 0..1) {
            val id = a.client.send(b.client.accountCode, "interruption $index")
            if (index == 0) b.before = { op, _ -> if (op == 6) throw IOException("Before receipt") }
            else b.after = { op, result -> if (op == 6) throw IOException("After receipt") else result }
            assertThrows(IOException::class.java) { b.client.sync() }
            val restored = b.restart()
            assertEquals(1, restored.messages().count { it.id == id })
            assertEquals(0, restored.sync())
            assertEquals(index + 1, restored.messages().size)
            b.stop()
            b.vault().use { vault ->
                val state = vault.load()
                assertEquals(128 - index - 1, state.keys.remaining)
                state.discard()
            }
            b.restart()
        }
        assertEquals(3, b.sent(6).size)
    }

    @Test
    fun uncertainDiskWriteStopsTheEndpointBeforeReceiptAndRecoversOneConsistentImage() = scenario { a, b, _ ->
        connect(a, b)
        a.client.send(b.client.accountCode, "warm up peer list")
        assertEquals(1, b.client.sync())
        a.client.send(b.client.accountCode, "save before acknowledging")
        b.slots.failCreate = true
        assertThrows(IOException::class.java) { b.client.sync() }
        assertThrows(IllegalStateException::class.java) { b.client.messages() }
        assertEquals(1, b.sent(6).size)
        b.slots.failCreate = false
        assertEquals(1, b.restart().messages().size)
        b.slots.failSync = true
        assertThrows(IOException::class.java) { b.client.sync() }
        assertEquals(1, b.sent(6).size)
        b.slots.failSync = false
        assertEquals(2, b.restart().messages().size)
        assertEquals(0, b.client.sync())
        assertEquals(2, b.sent(6).size)
        assertEquals(1, b.slots.keys.size)
    }

    @Test
    fun oldOrCorruptImageWrongRouteMissingKeyAndDuplicateWriterFailClosed() = scenario(MessageProfile.CLASSIC) { a, b, _ ->
        connect(a, b)
        assertThrows(OverlappingFileLockException::class.java) { a.vault() }
        val before = a.file.readBytes()
        a.client.renewDeviceList()
        a.stop()
        val latest = a.file.readBytes()
        assertFalse(latest.contentEquals(before))
        for (invalid in listOf(before, latest.copyOf(8), latest + 0.toByte(),
            latest.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() })) {
            a.file.writeBytes(invalid)
            assertThrows(Exception::class.java) { a.restart() }
            assertArrayEquals(invalid, a.file.readBytes())
        }
        a.file.writeBytes(latest)
        assertThrows(IllegalStateException::class.java) { a.start() }
        assertThrows(IllegalStateException::class.java) {
            PrivateMessenger.restore(a.vault(), MessageProfile.HYBRID) { error("must reject before connection") }
        }
        assertThrows(IllegalArgumentException::class.java) {
            PrivateMessenger.restore(a.vault(), MessageProfile.CLASSIC) { b.channel() }
        }
        assertEquals(MessageProfile.CLASSIC, a.restart().profile)
        a.stop()
        a.slots.keys.clear()
        assertThrows(IllegalStateException::class.java) { a.restart() }
        assertThrows(IllegalStateException::class.java) { a.start() }
        assertArrayEquals(latest, a.file.readBytes())
    }

    @Test
    fun hybridUploadResumesAfterTheRelayAlreadyUsedOneKey() = interruptedUpload(MessageProfile.HYBRID)

    @Test
    fun compositeUploadResumesWithoutRegeneratingAnyOfTheTenChunks() = interruptedUpload(MessageProfile.COMPOSITE)

    private fun interruptedUpload(profile: MessageProfile) = scenario(profile) { a, b, _ ->
        val sender = a.start()
        var uploads = 0
        b.after = { op, bytes ->
            if (op == 3 && ++uploads == 2) throw IOException("Lost second key upload confirmation")
            bytes
        }
        assertThrows(IOException::class.java) { b.start() }
        val account = b.vault().use { vault ->
            val saved = vault.load()
            checkNotNull(saved.account).also { saved.discard() }
        }
        sender.trustContact(account)
        // Let a real sender claim a key while the owner is restarting.
        sender.send(account, "offline while uploading")
        val receiver = b.restart()
        receiver.trustContact(sender.accountCode)
        assertEquals(1, receiver.sync())
        val expected = if (profile.composite) List(9) { 14 } + 2 else List(4) { 32 }
        assertEquals(expected, b.sent(3).map { it[5].toInt() })
        assertTrue(b.sent(3).all { it.size == 6 + it[5].toInt() * profile.offerBytes && it.size + 80 <= 65536 })
        assertEquals(1, b.sent(7).size)
        assertEquals("offline while uploading", receiver.messages().single().text)
    }

    @Test
    fun interruptedLinkApprovalAndHistorySurviveWithoutRepeatingConsent() = interruptedApproval(MessageProfile.HYBRID)

    @Test
    fun compositeLinkAndHistoryKeepTheExactRosterDuringRecovery() = interruptedApproval(MessageProfile.COMPOSITE)

    private fun interruptedApproval(profile: MessageProfile) = scenario(profile) { a, b, c ->
        connect(a, b)
        val account = a.client.accountCode
        b.client.send(account, "before approval")
        a.client.sync()
        val link = c.start(primary = false).requestLink(a.client.createLinkInvitation(), true)
        a.after = { op, result -> if (op == 1) throw IOException("Lost roster reply") else result }
        assertThrows(IOException::class.java) { a.client.approveLink(link.response, link.comparison, true) }
        a.restart().sync()
        assertArrayEquals(a.sent(1).takeLast(2)[0], a.sent(1).last())
        val companion = c.restart()
        companion.finishLink()
        companion.trustContact(b.client.accountCode)
        val target = companion.deviceCode
        b.client.send(account, "after approval")
        a.client.sync()
        assertEquals(1, a.restart().transferApprovedHistory(target))
        assertThrows(IllegalStateException::class.java) { a.restart().transferApprovedHistory(target) }
        assertEquals(2, c.restart().sync())
        assertEquals("before approval", c.client.messages().single { it.imported }.text)
        assertEquals("after approval", c.client.messages().single { !it.imported }.text)
        c.restart().send(b.client.accountCode, "companion reply")
        assertEquals(1, b.client.sync())
        a.restart().unlink(target)
        assertFalse(a.restart().syncEnabled)
        assertThrows(IllegalStateException::class.java) { c.restart().sync() }
    }

    @Test
    fun restoredDirectoryRejectsOlderListAndHybridProfileNeverAcceptsClassicOffers() =
        checkDowngrade(MessageProfile.HYBRID, MessageProfile.CLASSIC)

    @Test
    fun compositePinsSurviveRestartAndRejectEdOnlyPeers() =
        checkDowngrade(MessageProfile.COMPOSITE, MessageProfile.HYBRID)

    private fun checkDowngrade(profile: MessageProfile, older: MessageProfile) = scenario(profile) { a, b, c ->
        connect(a, b)
        var old: ByteArray? = null
        a.after = { op, bytes -> if (op == 2) old = bytes.copyOf(); bytes }
        a.client.send(b.client.accountCode, "record first roster")
        val saved = checkNotNull(old)
        a.after = { _, bytes -> bytes }
        b.client.renewDeviceList()
        a.client.send(b.client.accountCode, "record second roster")
        a.restart()
        var lookup = 0
        a.after = { op, response -> if (op == 2 && ++lookup == 2) saved else response }
        assertThrows(IllegalArgumentException::class.java) { a.client.send(b.client.accountCode, "stop rollback") }
        a.after = { _, response -> response }
        a.stop()
        assertThrows(IllegalStateException::class.java) {
            PrivateMessenger.restore(a.vault(), older) { throw AssertionError("wrong profile reached connection") }
        }
        a.restart()
        val classic = PrivateMessenger(c.channel(), true, older)
        try {
            a.client.trustContact(classic.accountCode)
            assertThrows(IllegalStateException::class.java) { a.client.send(classic.accountCode, "no fallback") }
            val invitation = classic.createLinkInvitation()
            val offer = DeviceApproval(null, profile) { System.currentTimeMillis() }
            val keys = DeviceKeys(a.client.deviceCode, profile)
            assertThrows(IllegalArgumentException::class.java) { offer.request(invitation, keys, true) }
            keys.signer.discard()
            assertEquals(2, a.sent(4).size)
            assertTrue(a.traffic.all { it.copyOf(4).contentEquals("PZP${profile.version}".toByteArray()) })
        } finally { classic.close() }
    }

    @Test
    fun changingHybridKeyOrEncapsulationBreaksAuthenticationWithoutConsumingTheValidCopy() =
        changedCopy(MessageProfile.HYBRID)

    @Test
    fun changedCompositeOfferOrCiphertextLeavesTheUsableKeyAndDeliveryIntact() =
        changedCopy(MessageProfile.COMPOSITE)

    private fun changedCopy(profile: MessageProfile) = scenario(profile) { a, b, _ ->
        connect(a, b)
        a.after = { op, result ->
            if (op == 2) result.copyOf().also {
                val index = it.size - profile.signatureBytes - 1
                it[index] = (it[index].toInt() xor 1).toByte()
            }
            else result
        }
        assertThrows(IllegalArgumentException::class.java) { a.client.send(b.client.accountCode, "bad key") }
        assertTrue(a.sent(4).isEmpty())
        a.after = { _, result -> result }
        a.client.send(b.client.accountCode, "one valid message")
        b.after = { op, result ->
            if (op == 5 && result.size > 1) result.copyOf().also {
                val offset = 1 + 2 + profile.listBytes(1) + BatchHeader.SIZE + 16 + profile.referenceBytes
                it[offset] = (it[offset].toInt() xor 1).toByte()
            } else result
        }
        assertThrows(IllegalArgumentException::class.java) { b.client.sync() }
        assertTrue(b.client.messages().isEmpty())
        assertTrue(b.sent(6).isEmpty())
        assertEquals(1, b.restart().sync())
        assertEquals("one valid message", b.client.messages().single().text)
    }

    @Test
    fun compositePairingRequiresEveryFrameAndBothSignaturesBeforeConsent() =
        scenario(MessageProfile.COMPOSITE) { a, _, c ->
            val primary = a.start()
            val linked = c.start(primary = false)
            val previous = primary.createInvitationQr()
            val invitation = primary.createInvitationQr()
            val parts = linked.pairingScan()
            assertEquals(8, parts.expected)
            assertEquals(16, invitation.displayCode.split(' ').size)
            fun frame(index: Int) = parts.add(invitation.render(320, index), 320, 320)
            assertTrue(frame(7) == null)
            assertTrue(frame(7) == null)
            assertEquals(1, parts.received)
            assertThrows(IllegalArgumentException::class.java) { parts.addPart(previous.part(0)) }
            assertThrows(IllegalArgumentException::class.java) { parts.addPart("3/invalid/4/other") }
            val conflict = invitation.part(7).let { it.dropLast(1) + if (it.last() == 'A') "B" else "A" }
            assertThrows(IllegalArgumentException::class.java) { parts.addPart(conflict) }
            for (i in 0..5) assertTrue(frame(i) == null)
            assertFalse(primary.syncEnabled)
            val scan = checkNotNull(frame(6))
            assertEquals(invitation.payload, scan.payload)
            assertThrows(IllegalStateException::class.java) { parts.addPart(invitation.part(6)) }
            assertThrows(IllegalArgumentException::class.java) { linked.replyToInvitation(scan, "incorrect") }
            val answer = linked.replyToInvitation(scan, invitation.displayCode, true)
            // Recompute all frame IDs over a forged proof. The QR checksum cannot replace either signature.
            fun corrupt(input: PairingQr, n: Int, receiver: PrivateMessenger) {
                val v3 = MessageProfile.COMPOSITE
                val body = input.payload.raw(if (input.invitation) v3.invitationBytes else v3.responseBytes)
                val offset = body.size - n
                body[offset] = (body[offset].toInt() xor 1).toByte()
                val forged = PairingQr(body.code(), input.invitation, true, input.comparison, true)
                val collector = receiver.pairingScan()
                assertThrows(IllegalArgumentException::class.java) {
                    repeat(forged.frameCount) { collector.addPart(forged.part(it)) }
                }
            }
            for (n in listOf(1, MessageProfile.COMPOSITE.signatureBytes)) {
                corrupt(invitation, n, linked)
                corrupt(answer, n, primary)
            }
            assertFalse(primary.syncEnabled)
            val response = ReviewQrFrame.scan(primary, ReviewQrFrame.pack(answer))
            val route = primary.approveScannedDevice(response, answer.displayCode, shareHistory = false)
            assertThrows(IllegalStateException::class.java) { primary.approveScannedDevice(response, answer.displayCode) }
            c.restart().finishLink()
            assertFalse(a.restart().approvedDevices.single().historyAllowed)
            assertThrows(IllegalStateException::class.java) { a.client.transferApprovedHistory(route) }
        }

    @Test
    fun cleanQrFramesStayReadableWhenPerspectiveDetectionMisses() {
        // These synthetic masks include known misses in the normal ZXing detector.
        for (seed in listOf(5, 43, 68, 92)) {
            val data = ByteArray(if (seed % 2 == 0) 132 else 149)
            java.util.Random(seed.toLong()).nextBytes(data)
            val qr = PairingQr(data.code(), data.size == 132, false, ByteArray(16).code())
            for (w in listOf(192, 240, 384, 768)) {
                var frame = qr.render(w)
                repeat(4) {
                    assertEquals(qr.payload, PairingQr.decode(frame, w, w))
                    frame = IntArray(frame.size) { frame[(w - 1 - it % w) * w + it / w] }
                }
            }
        }
    }

    @Test
    fun qrFlowNeedsBothComparisonsAndDecliningHistorySurvivesAnAppRestart() = scenario { a, b, c ->
        connect(a, b)
        val primary = a.client
        val secondary = c.start(primary = false)
        b.client.send(primary.accountCode, "private history")
        primary.sync()
        val invite = primary.createInvitationQr()
        val width = 360
        val pixels = invite.render(width)
        val rotated = IntArray(pixels.size) { pixels[(width - 1 - it % width) * width + it / width] }
        val scan = secondary.scanPairingQr(rotated, width, width)
        assertThrows(IllegalArgumentException::class.java) { secondary.replyToInvitation(scan, "wrong") }
        val reply = secondary.replyToInvitation(scan, invite.displayCode, true)
        val approval = ReviewQrFrame.scan(primary, ReviewQrFrame.pack(reply))
        assertTrue(approval.requestsHistory)
        assertThrows(IllegalArgumentException::class.java) { primary.approveScannedDevice(approval, "wrong") }
        assertThrows(IllegalStateException::class.java) { primary.approveScannedDevice(approval, reply.displayCode) }
        assertFalse(primary.syncEnabled)

        val again = primary.createInvitationQr()
        val response = secondary.replyToInvitation(ReviewQrFrame.scan(secondary, ReviewQrFrame.pack(again)), again.displayCode, true)
        val valid = ReviewQrFrame.scan(primary, ReviewQrFrame.pack(response))
        val approved = primary.approveScannedDevice(valid, response.displayCode)
        val time = primary.approvedDevices.single().approvedAtMillis
        c.restart().finishLink()
        c.client.trustContact(b.client.accountCode)
        val record = a.restart().approvedDevices.single()
        assertEquals(time, record.approvedAtMillis)
        assertFalse(record.historyAllowed)
        assertEquals(approved, record.deviceCode)
        assertThrows(IllegalStateException::class.java) { a.client.transferApprovedHistory(approved) }
        b.client.send(a.client.accountCode, "future only")
        assertEquals(1, c.restart().sync())
        assertEquals("future only", c.client.messages().single().text)
        a.client.unlink(approved)
        assertTrue(a.restart().approvedDevices.isEmpty())
    }

    @Test
    fun arbitraryImagesAndExpiredOrCancelledScansDoNotAuthoriseADevice() = scenario { a, _, c ->
        val primary = a.start()
        val secondary = c.start(primary = false)
        assertThrows(IllegalArgumentException::class.java) { secondary.scanPairingQr(IntArray(240 * 240), 240, 240) }
        assertThrows(IllegalArgumentException::class.java) { secondary.scanPairingQr(IntArray(8), 240, 240) }
        val unsigned = ByteArray(132).also { java.util.Random(92).nextBytes(it) }
        val forged = PairingQr(unsigned.code(), true, false, ByteArray(16).code())
        assertThrows(IllegalArgumentException::class.java) { secondary.scanPairingQr(forged.render(240), 240, 240) }
        val invite = primary.createInvitationQr()
        val read = ReviewQrFrame.scan(secondary, ReviewQrFrame.pack(invite))
        val reply = secondary.replyToInvitation(read, invite.displayCode)
        primary.cancelLink()
        assertThrows(IllegalStateException::class.java) { ReviewQrFrame.scan(primary, ReviewQrFrame.pack(reply)) }
        val original = primary.createInvitationQr()
        val offer = secondary.replyToInvitation(ReviewQrFrame.scan(secondary, ReviewQrFrame.pack(original)), original.displayCode)
        val check = ReviewQrFrame.scan(primary, ReviewQrFrame.pack(offer))
        assertFalse(check.requestsHistory)
        assertThrows(IllegalArgumentException::class.java) { primary.approveScannedDevice(check, offer.displayCode, true) }
        assertTrue(a.restart().approvedDevices.isEmpty())
    }

    @Test
    fun replacedContactKeyCannotSilentlyChangeAnAddressBookSendEvenAfterRestart() = scenario { a, b, c ->
        val sender = a.start()
        val trusted = b.start().accountCode
        val other = c.start().accountCode
        val ref = "synthetic contact reference"
        assertEquals(ContactKeyStatus.UNVERIFIED, sender.contactKeyStatus(ref, trusted))
        sender.trustContact(trusted, ref)
        // A second verified contact cannot be substituted for the first one.
        sender.trustContact(other, "different contact")
        val restored = a.restart()
        val count = a.traffic.size
        assertEquals(ContactKeyStatus.CHANGED, restored.contactKeyStatus(ref, other))
        assertThrows(IllegalStateException::class.java) { restored.trustContact(other, ref) }
        assertThrows(IllegalStateException::class.java) { restored.sendVerified(ref, other, "blocked") }
        assertEquals(count, a.traffic.size)
        b.client.trustContact(restored.accountCode)
        restored.sendVerified(ref, trusted, "verified")
        assertEquals(1, b.client.sync())
        assertTrue(a.traffic.none { it.toString(Charsets.ISO_8859_1).contains(ref) })
    }

    @Test
    fun changedRosterAfterLostReplyOnlyQueriesTheDigestOfTheCommittedBatch() = scenario { a, b, c ->
        connect(a, b)
        val link = c.start(false).requestLink(b.client.createLinkInvitation())
        val id = b.client.approveLink(link.response, link.comparison)
        c.client.finishLink()
        a.after = { op, result -> if (op == 4) throw IOException("Lost commit reply") else result }
        assertThrows(IOException::class.java) { a.client.send(b.client.accountCode, "before removal") }
        b.client.unlink(id)
        val restored = a.restart()
        assertEquals(restored.unconfirmedId, restored.retryPending())
        assertEquals(1, a.sent(4).size)
        assertEquals(21, a.sent(8).single().size)
        assertEquals(1, b.client.sync())
        assertThrows(IllegalStateException::class.java) { c.client.sync() }
    }

    @Test
    fun unsubmittedBatchForOldDeviceListCannotBeSilentlyResentOrDismissed() = scenario { a, b, _ ->
        connect(a, b)
        a.before = { op, _ -> if (op == 4) throw IOException("No submission") }
        assertThrows(IOException::class.java) { a.client.send(b.client.accountCode, "uncertain") }
        b.client.renewDeviceList()
        val restored = a.restart()
        val oldId = checkNotNull(restored.unconfirmedId)
        assertThrows(IllegalStateException::class.java) { restored.retryPending() }
        assertEquals(1, a.sent(4).size)
        assertTrue(restored.messages().isEmpty())
        assertThrows(IllegalArgumentException::class.java) { restored.dismissUnconfirmed("wrong") }
        assertTrue(restored.hasUnconfirmedSend)
        restored.dismissUnconfirmed(oldId)
        assertFalse(a.restart().hasUnconfirmedSend)
        assertEquals(0, b.client.sync())
    }

    @Test
    fun observedSignedRemovalPersistsWithoutLockingTheCompanionOutOfAlreadyReadText() = scenario { a, b, c ->
        connect(a, b)
        val reply = c.start(false).requestLink(a.client.createLinkInvitation())
        val route = a.client.approveLink(reply.response, reply.comparison)
        c.client.finishLink()
        c.client.trustContact(b.client.accountCode)
        b.client.send(a.client.accountCode, "already received")
        c.client.sync()
        a.client.unlink(route)
        val frame = "PZP2".toByteArray() + 2.toByte() + a.client.accountCode.raw(32)
        val signedRemoval = a.channel().exchange(frame)
        // Present the genuine, primary-signed removal once. Later the relay could withhold it.
        c.after = { op, response -> if (op == 2) signedRemoval else response }
        assertThrows(IllegalStateException::class.java) { c.client.sync() }
        val offline = c.restart()
        assertFalse(offline.syncEnabled)
        assertEquals("already received", offline.messages().single().text)
        val count = c.traffic.size
        assertThrows(IllegalStateException::class.java) { offline.sync() }
        assertEquals(count, c.traffic.size)
        c.stop()
        c.vault().use { vault ->
            val state = vault.load()
            assertTrue(state.revoked)
            assertEquals(0, state.keys.remaining)
            state.discard()
        }
    }
}
