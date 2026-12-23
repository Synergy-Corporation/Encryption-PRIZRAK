package dev.wirepost.prizrak

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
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
        var clock: () -> Long = System::currentTimeMillis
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
            client = PrivateMessenger.createStored(channel(), primary, profile, vault(), now = { clock() })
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
            client = PrivateMessenger.restore(vault(), profile, { clock() }) { channel() }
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

    private fun link(phone: PrivateMessenger, laptop: PrivateMessenger, history: Boolean = false): String {
        val response = laptop.requestLink(phone.createLinkInvitation(), history)
        val route = phone.approveLink(response.response, response.comparison, history)
        laptop.finishLink()
        return route
    }

    @Test
    fun overlappingSendersUseDifferentOffersAndBothArriveOnce() {
        for (profile in listOf(MessageProfile.HYBRID, MessageProfile.COMPOSITE)) scenario(profile) { a, b, c ->
            connect(a, b)
            val peer = c.start()
            peer.trustContact(b.client.accountCode)
            b.client.trustContact(peer.accountCode)
            var other: String? = null
            a.before = { op, _ ->
                if (op == 4 && other == null) other = peer.send(b.client.accountCode, "simultaneous")
            }
            val first = a.client.send(b.client.accountCode, "first")
            assertEquals(2, b.client.sync())
            assertEquals(listOf(other, first), b.client.messages().map { it.id })
            assertFalse(a.client.hasUnconfirmedSend)
            assertFalse(peer.hasUnconfirmedSend)
            assertEquals(0, b.restart().sync())
        }
    }

    @Test
    fun competingForTheSameOfferKeepsBothDraftsAndAllowsIndependentRecovery() {
        for (profile in listOf(MessageProfile.HYBRID, MessageProfile.COMPOSITE)) scenario(profile) { a, b, c ->
            connect(a, b)
            val carol = c.start()
            val bob = b.client.accountCode
            carol.trustContact(bob)
            carol.trustContact(a.client.accountCode)
            b.client.trustContact(carol.accountCode)
            a.client.trustContact(carol.accountCode)
            // Reuse the same directory snapshot to model two clients seeing the last available offer.
            var selected: ByteArray? = null
            a.after = { op, reply -> if (op == 2) selected = reply.copyOf(); reply }
            var lookup = 0
            c.after = { op, reply -> if (op == 2 && ++lookup == 2) checkNotNull(selected) else reply }
            a.before = { op, _ -> if (op == 4) carol.send(bob, "concurrent") }
            val first = assertThrows(OfferUnavailableException::class.java) { a.client.send(bob, "keep this") }.pendingId
            val original = a.sent(4).single()
            assertEquals(1, b.client.sync())
            val sender = a.restart()
            assertEquals("keep this", sender.unconfirmedMessage(first)?.text)
            assertThrows(OfferUnavailableException::class.java) { sender.retryPending(first) }
            assertArrayEquals(original, a.sent(4).last())
            assertThrows(IllegalStateException::class.java) { sender.send(bob, "same conversation") }
            assertThrows(IllegalStateException::class.java) { sender.removeContact(bob) }
            a.after = { op, reply -> if (op == 4) throw IOException("Lost second reply") else reply }
            assertThrows(IOException::class.java) { sender.send(carol.accountCode, "unrelated") }
            val restored = a.restart()
            assertEquals(2, restored.unconfirmedIds.size)
            val second = restored.unconfirmedIds.last()
            assertEquals("unrelated", restored.unconfirmedMessage(second)?.text)
            assertEquals(second, restored.retryPending(second))
            assertEquals(1, carol.sync())
            assertEquals(listOf(first), restored.unconfirmedIds)
            assertEquals(first, a.restart().retryAfterConfirmedNonDelivery(first))
            assertEquals(1, b.client.sync())
            assertEquals(listOf("concurrent", "keep this"), b.client.messages().map { it.text })
            assertEquals(first, b.client.messages().last().id)
            assertFalse(a.restart().hasUnconfirmedSend)
            assertEquals(setOf(first, second), a.client.messages().map { it.id }.toSet())
            assertEquals(0, b.restart().sync())
            assertEquals(0, c.restart().sync())
        }
    }

    @Test
    fun missingOrFalseReceiptCannotAutomaticallyReplaceAnAcceptedMessage() = scenario { a, b, _ ->
        connect(a, b)
        val peer = b.client.accountCode
        var receipt: ByteArray? = byteArrayOf(0)
        a.after = { op, reply ->
            when (op) {
                4 -> byteArrayOf(1, 5)
                8 -> receipt ?: reply
                else -> reply
            }
        }
        val id = assertThrows(OfferUnavailableException::class.java) { a.client.send(peer, "original") }.pendingId
        assertEquals(1, b.client.sync())
        assertThrows(OfferUnavailableException::class.java) { a.client.retryPending() }
        receipt = ByteArray(33)
        assertThrows(IllegalStateException::class.java) { a.client.retryAfterConfirmedNonDelivery(id) }
        receipt = null
        assertEquals(id, a.client.retryPending())
        assertTrue(a.sent(4).all { it.contentEquals(a.sent(4).first()) })
        assertEquals(0, b.restart().sync())
        assertEquals(id, b.client.messages().single().id)
        assertEquals(id, a.restart().messages().single().id)
    }

    @Test
    fun delayedOriginalReceiptConfirmsAnInterruptedReplacementAfterRestart() = scenario { a, b, _ ->
        connect(a, b)
        var tries = 0
        a.before = { op, _ -> if (op == 4 && ++tries == 3) throw IOException("Replacement interrupted") }
        a.after = { op, reply ->
            when (op) {
                4 -> byteArrayOf(1, 5)
                8 -> byteArrayOf(0)
                else -> reply
            }
        }
        val id = assertThrows(OfferUnavailableException::class.java) {
            a.client.send(b.client.accountCode, "delayed receipt")
        }.pendingId
        assertThrows(IOException::class.java) { a.client.retryAfterConfirmedNonDelivery(id) }
        assertEquals(3, a.sent(4).size)
        assertFalse(a.sent(4).first().contentEquals(a.sent(4).last()))
        val restored = a.restart()
        assertEquals(id, restored.retryPending())
        assertEquals(1, b.client.sync())
        assertEquals(id, b.client.messages().single().id)
        assertEquals(id, a.restart().messages().single().id)
        assertEquals(0, b.restart().sync())
    }

    @Test
    fun boundedOutboxSurvivesRestartAndReleasesOnlyTheSelectedConversation() =
        withReviewPort(privateMode = true, fullRoster = true) { profiles, port ->
            val devices = List(10) { Device(it, profiles, WsspReviewClient.loopback(port), MessageProfile.CLASSIC) }
            try {
                val sender = devices.first()
                val home = sender.start()
                val peers = devices.drop(1).map { it.start() }
                for (peer in peers) {
                    home.trustContact(peer.accountCode)
                    peer.trustContact(home.accountCode)
                }
                sender.before = { op, _ -> if (op == 4) throw IOException("Unsent") }
                repeat(DeviceState.MAX_PENDING) { i ->
                    assertThrows(IOException::class.java) { home.send(peers[i].accountCode, "draft $i") }
                }
                val full = sender.restart()
                val ids = full.unconfirmedIds
                assertEquals(DeviceState.MAX_PENDING, ids.size)
                assertThrows(IllegalStateException::class.java) { full.send(peers.last().accountCode, "no room") }
                assertEquals(ids[3], full.retryPending(ids[3]))
                assertEquals(1, peers[3].sync())
                full.send(peers.last().accountCode, "room now")
                assertEquals(1, peers.last().sync())
                val saved = sender.restart()
                assertEquals(ids - ids[3], saved.unconfirmedIds)
                assertEquals("draft 0", saved.unconfirmedMessage(ids[0])?.text)
            } finally { devices.forEach { it.close() } }
        }

    @Test
    fun formatThreePendingBatchRestoresWithoutChangingTheSealedBytes() = scenario { a, b, _ ->
        connect(a, b)
        a.before = { op, _ -> if (op == 4) throw IOException("Unsent") }
        assertThrows(IOException::class.java) { a.client.send(b.client.accountCode, "pending before update") }
        val id = checkNotNull(a.client.unconfirmedId)
        a.stop()
        a.vault().use { vault ->
            val current = vault.load()
            val batch = current.outbox.getValue(id).bytes
            val image = current.encode()
            // Format 3 had a single boolean in place of the count and no earlier-digest count.
            val offset = (0..image.size - batch.size).first { at -> batch.indices.all { image[at + it] == batch[it] } }
            val count = offset - 5
            assertEquals(1, image[count - 1].toInt())
            assertEquals(0, image[count].toInt())
            val old = image.copyOf(count) + image.copyOfRange(count + 1, image.size)
            old[3] = 3
            val restored = DeviceState.decode(old)
            assertArrayEquals(batch, restored.outbox.getValue(id).bytes)
            vault.save(restored)
            restored.discard()
            current.discard()
            old.fill(0)
            image.fill(0)
        }
        assertEquals(id, a.restart().retryPending())
        assertArrayEquals(a.sent(4).first(), a.sent(4).last())
        assertEquals(1, b.client.sync())
        assertEquals(id, b.client.messages().single().id)
    }

    @Test
    fun changedRosterBlocksReplacementAndDismissalReturnsTheDraft() = scenario { a, b, _ ->
        connect(a, b)
        a.before = { op, _ -> if (op == 4) throw IOException("Interrupted") }
        assertThrows(IOException::class.java) { a.client.send(b.client.accountCode, "save this draft") }
        val id = checkNotNull(a.client.unconfirmedId)
        b.client.renewDeviceList()
        val restored = a.restart()
        assertThrows(IllegalStateException::class.java) { restored.retryAfterConfirmedNonDelivery(id) }
        assertEquals(1, a.sent(4).size)
        assertEquals("save this draft", restored.dismissUnconfirmed(id)?.text)
        assertFalse(a.restart().hasUnconfirmedSend)
        assertEquals(0, b.client.sync())
    }

    @Test
    fun offlineCompanionCanRefreshOrBePausedOnlyByThePrimary() {
        for (profile in listOf(MessageProfile.HYBRID, MessageProfile.COMPOSITE)) scenario(profile) { a, b, c ->
            val time = System.currentTimeMillis()
            a.clock = { time }
            b.clock = { time }
            c.clock = { time }
            connect(a, b)
            val laptop = c.start(false)
            // Age only the offers, leaving the signed list and the transport clocks current.
            c.after = { op, reply ->
                if (op == 11) c.clock = { time - DeviceKeys.LIFETIME + 90_000L }
                reply
            }
            val owner = a.client
            val account = owner.accountCode
            val peer = b.client.accountCode
            val route = link(owner, laptop)
            c.after = { _, reply -> reply }
            c.clock = { time }
            assertEquals(DeviceKeyStatus.EXPIRING, owner.refreshApprovedDevices().single().keyStatus)
            val queued = b.client.send(account, "before pause")
            val sent = laptop.send(peer, "from companion before pause")
            assertThrows(IllegalStateException::class.java) { laptop.setDevicePaused(route, true) }
            assertThrows(IllegalArgumentException::class.java) { owner.setDevicePaused(owner.deviceCode, true) }
            a.clock = { time + 91_000L }
            b.clock = { time + 91_000L }
            assertEquals(DeviceKeyStatus.NEEDS_SYNC, owner.refreshApprovedDevices().single().keyStatus)
            val missing = assertThrows(DeviceUnavailableException::class.java) { owner.send(peer, "paused?") }
            assertEquals(route, missing.deviceCode)
            assertTrue(missing.onOwnAccount)
            val peerMissing = assertThrows(DeviceUnavailableException::class.java) { b.client.send(account, "blocked") }
            assertFalse(peerMissing.onOwnAccount)
            assertFalse(b.client.hasUnconfirmedSend)
            assertEquals(1, b.sent(4).size)
            owner.setDevicePaused(route, true)
            val phone = a.restart()
            assertTrue(phone.approvedDevices.single().paused)
            assertThrows(DeviceUnavailableException::class.java) { phone.setDevicePaused(route, false) }
            val onlyPhone = b.client.send(account, "during pause")
            val fromPhone = phone.send(peer, "reply during pause")
            assertEquals(3, phone.sync()) // Both earlier copies, plus the new phone-only delivery.
            assertEquals(2, b.client.sync())
            assertEquals(setOf(queued, sent, onlyPhone, fromPhone), phone.messages().map { it.id }.toSet())
            assertEquals(setOf(queued, sent, onlyPhone, fromPhone), b.client.messages().map { it.id }.toSet())
            val back = c.restart()
            assertThrows(IllegalStateException::class.java) { back.send(peer, "cannot send while paused") }
            assertTrue(back.deliveryPaused)
            c.clock = { time + 91_000L }
            assertEquals(1, back.sync())
            assertEquals(DeviceKeyStatus.READY, phone.refreshApprovedDevices().single().keyStatus)
            phone.setDevicePaused(route, false)
            val resumed = b.client.send(account, "after resume")
            assertEquals(1, phone.sync())
            assertEquals(1, back.sync())
            assertFalse(back.deliveryPaused)
            assertEquals(setOf(queued, sent, resumed), c.restart().messages().map { it.id }.toSet())
            assertEquals(0, c.client.sync())
            phone.setDevicePaused(route, true)
            phone.unlink(route)
            assertThrows(IllegalStateException::class.java) { c.client.sync() }
            assertTrue(c.client.revoked)
        }
    }

    @Test
    fun futureRosterOrOfferWaitsWithoutBlockingOtherContacts() {
        for (profile in listOf(MessageProfile.HYBRID, MessageProfile.COMPOSITE)) {
            for (offerOnly in listOf(false, true)) scenario(profile) { a, b, c ->
                val time = System.currentTimeMillis()
                a.clock = { time }
                b.clock = { time - 20_000 }
                c.clock = { time + 110_000 }
                connect(a, b)
                val carol = c.start()
                if (offerOnly) {
                    c.clock = { time }
                    carol.renewDeviceList() // Only the original key offers are ahead now.
                }
                carol.trustContact(b.client.accountCode)
                b.client.trustContact(carol.accountCode)
                val delayed = carol.send(b.client.accountCode, "clock skew")
                val ready = a.client.send(b.client.accountCode, "unrelated")
                assertEquals(1, b.client.sync())
                assertEquals(ready, b.client.messages().single().id)
                assertEquals(1, b.client.deferredCount)
                assertEquals(0, b.restart().sync())
                b.clock = { time }
                assertEquals(1, b.client.sync())
                assertEquals(listOf(ready, delayed), b.client.messages().map { it.id })
                assertEquals(0, b.restart().sync())
                assertEquals(0, b.client.deferredCount)
            }
        }
    }

    @Test
    fun directoryValidationIsIsolatedButTransportAndDiskErrorsStopBeforeAcknowledgement() = scenario { a, b, c ->
        connect(a, b)
        val carol = c.start()
        carol.trustContact(b.client.accountCode)
        b.client.trustContact(carol.accountCode)
        val first = carol.send(b.client.accountCode, "deferred")
        val second = a.client.send(b.client.accountCode, "ready")
        var peer = false
        b.before = { op, frame ->
            peer = op == 2 && frame.copyOfRange(5, frame.size).code() == carol.accountCode
            if (peer) throw IOException("Unavailable transport")
        }
        assertThrows(IOException::class.java) { b.client.sync() }
        assertTrue(b.sent(6).isEmpty())
        assertEquals(0, b.client.deferredCount)
        b.before = { op, frame -> peer = op == 2 && frame.copyOfRange(5, frame.size).code() == carol.accountCode }
        b.after = { _, reply -> if (peer) reply.copyOf(reply.size - 1) else reply }
        b.slots.failCreate = true
        assertThrows(IOException::class.java) { b.client.sync() }
        assertTrue(b.sent(6).isEmpty())
        b.slots.failCreate = false
        b.restart()
        b.before = { op, frame -> peer = op == 2 && frame.copyOfRange(5, frame.size).code() == carol.accountCode }
        b.after = { _, reply -> if (peer) reply.copyOf(reply.size - 1) else reply }
        assertEquals(1, b.client.sync())
        assertEquals(second, b.client.messages().single().id)
        assertEquals(1, b.client.deferredCount)
        assertEquals(1, b.restart().sync())
        assertEquals(first, b.client.messages().last().id)
    }

    @Test
    fun approvalDuringPollingPreservesIncomingAndSentCopies() {
        for (profile in listOf(MessageProfile.HYBRID, MessageProfile.COMPOSITE)) {
            for (incoming in listOf(true, false)) scenario(profile) { a, b, c ->
                val phone = a.start()
                val peer = b.start()
                val laptop = c.start(false)
                link(phone, laptop)
                peer.trustContact(phone.accountCode)
                var id: String? = null
                c.before = { op, _ ->
                    if (op == 5 && id == null) {
                        phone.trustContact(peer.accountCode)
                        id = if (incoming) peer.send(phone.accountCode, "first") else phone.send(peer.accountCode, "first")
                    }
                }
                assertEquals(1, laptop.sync())
                assertEquals(1, if (incoming) phone.sync() else peer.sync())
                assertEquals(id, phone.messages().single().id)
                assertEquals(id, peer.messages().single().id)
                assertEquals(0, c.restart().sync())
                assertEquals(id, c.client.messages().single().id)
                assertTrue(c.client.recentDeliveryIssues.isEmpty())
            }
        }
    }

    @Test
    fun failedApprovalRefreshPreservesTheOriginalCopyAndKey() = scenario { a, b, c ->
        val phone = a.start()
        val peer = b.start()
        val laptop = c.start(false)
        link(phone, laptop)
        peer.trustContact(phone.accountCode)
        var id: String? = null
        c.before = { op, _ ->
            if (op == 5 && id == null) {
                phone.trustContact(peer.accountCode)
                id = peer.send(phone.accountCode, "first")
            } else if (op == 11 && id != null) throw IOException("Contact refresh interrupted")
        }
        assertThrows(IOException::class.java) { laptop.sync() }
        assertTrue(c.sent(6).isEmpty())
        assertTrue(laptop.recentDeliveryIssues.isEmpty())
        assertEquals(1, c.restart().sync())
        assertEquals(id, c.client.messages().single().id)
        assertEquals(0, c.restart().sync())
    }

    @Test
    fun historyConflictPreservesTheLiveRecordAndAllOtherApprovedEntries() {
        for (profile in listOf(MessageProfile.HYBRID, MessageProfile.COMPOSITE)) scenario(profile) { a, b, c ->
            connect(a, b)
            val earlier = List(5) { a.client.send(b.client.accountCode, "record $it") }
            val sharedId = b.client.send(a.client.accountCode, "pre-link")
            assertEquals(1, a.client.sync())
            val route = link(a.client, c.start(false), history = true)
            c.stop()
            c.vault().use { vault ->
                val state = vault.load()
                val live = PrivateMessage(sharedId, b.client.accountCode, a.client.accountCode,
                    ByteArray(16).code(), 5L, "already received")
                state.history.merge(listOf(live))
                vault.save(state)
                state.discard()
            }
            assertEquals(6, a.client.transferApprovedHistory(route))
            assertEquals(5, c.restart().sync())
            assertEquals(0, c.restart().sync())
            val records = c.client.messages()
            assertEquals(earlier + sharedId, records.map { it.id })
            assertTrue(records.take(5).all { it.imported })
            assertEquals("already received", records.last().text)
            assertFalse(records.last().imported)
            assertEquals(listOf(DeliveryIssue.HISTORY_CONFLICT), c.client.recentDeliveryIssues)
            assertThrows(IllegalStateException::class.java) { a.restart().transferApprovedHistory(route) }
        }
    }

    @Test
    fun strangerCannotSpendKeysAndACompanionGetsOnlyPrimarySignedApprovals() = scenario { a, b, c ->
        val alice = a.start()
        val bob = b.start()
        alice.trustContact(bob.accountCode)
        assertThrows(IllegalStateException::class.java) { alice.send(bob.accountCode, "unapproved") }
        assertTrue(a.sent(4).isEmpty())
        assertEquals(0, bob.sync())
        val laptop = c.start(false)
        val pairing = laptop.requestLink(bob.createLinkInvitation())
        bob.approveLink(pairing.response, pairing.comparison)
        laptop.finishLink()
        assertEquals(ContactKeyStatus.UNVERIFIED, laptop.contactKeyStatus(alice.accountCode, alice.accountCode))
        assertThrows(IllegalStateException::class.java) { laptop.trustContact(alice.accountCode) }
        bob.trustContact(alice.accountCode, "local name")
        alice.send(bob.accountCode, "approved")
        assertEquals(1, bob.sync())
        assertEquals(1, c.restart().sync())
        assertEquals("approved", c.client.messages().single().text)
        assertEquals(ContactKeyStatus.VERIFIED, c.client.contactKeyStatus(alice.accountCode, alice.accountCode))
        assertEquals(ContactKeyStatus.UNVERIFIED, c.client.contactKeyStatus("local name", alice.accountCode))
        assertTrue(b.traffic.none { it.toString(Charsets.ISO_8859_1).contains("local name") })
        c.client.send(alice.accountCode, "signed contact")
        assertEquals(1, alice.sync())
        alice.send(bob.accountCode, "queued before removal")
        bob.removeContact(alice.accountCode)
        assertEquals(0, c.client.sync())
        assertEquals(DeliveryIssue.UNAPPROVED, c.restart().recentDeliveryIssues.last())
        assertThrows(IllegalStateException::class.java) { alice.send(bob.accountCode, "no longer approved") }
        assertThrows(IllegalStateException::class.java) { c.client.send(alice.accountCode, "blocked") }
    }

    @Test
    fun authenticatedUnreadableCopyIsIsolatedAndItsKeyRetiredBeforeReceipt() = scenario { a, b, c ->
        connect(a, b)
        val other = c.start()
        b.client.trustContact(other.accountCode)
        other.trustContact(b.client.accountCode)
        // Synthetic signer simulates a sender whose encryption provider produced
        // an unreadable copy. The real relay still checks the sender signature.
        a.stop()
        val fixture = a.vault().use { it.load() }
        try {
            val alice = a.restart()
            a.before = { op, frame ->
                if (op == 4) {
                    val end = frame.size - a.profile.signatureBytes
                    frame[end - 1] = (frame[end - 1].toInt() xor 1).toByte()
                    val head = frame.copyOfRange(5, 5 + BatchHeader.SIZE)
                    val body = frame.copyOfRange(5 + BatchHeader.SIZE + 3, end)
                    fixture.keys.signer.sign(head + body).copyInto(frame, end)
                }
            }
            alice.send(b.client.accountCode, "unreadable")
        } finally { fixture.discard() }
        other.send(b.client.accountCode, "still readable")
        b.before = { op, _ -> if (op == 6) throw IOException("Lost quarantine receipt") }
        assertThrows(IOException::class.java) { b.client.sync() }
        b.stop()
        b.vault().use { vault ->
            val state = vault.load()
            assertEquals(DeviceKeys.CAPACITY - 1, state.keys.remaining)
            assertEquals(DeliveryIssue.INVALID_CONTENT, state.rejected.single().reason)
            assertTrue(state.history.messages().isEmpty())
            state.discard()
        }
        assertEquals(1, b.restart().sync())
        assertEquals("still readable", b.client.messages().single().text)
        assertEquals(0, b.restart().sync())
    }

    @Test
    fun expiredSenderWaitsEncryptedAcrossRestartWhileOtherTrafficIsDelivered() = scenario { a, b, c ->
        val time = System.currentTimeMillis()
        val yesterday = time - DeviceRoster.DAY + 90_000L
        listOf(a, b, c).forEach { it.clock = { yesterday } }
        connect(a, b)
        val carol = c.start()
        carol.trustContact(b.client.accountCode)
        b.client.trustContact(carol.accountCode)
        a.client.send(b.client.accountCode, "waiting for Alice")
        b.clock = { time }
        c.clock = { time }
        b.client.renewDeviceList()
        carol.renewDeviceList()
        carol.send(b.client.accountCode, "ready now")
        // Only the receiver has crossed Alice's expiry. No sleeps or real accounts.
        b.clock = { time + 95_000L }
        assertEquals(1, b.client.sync())
        assertEquals("ready now", b.client.messages().single().text)
        assertEquals(1, b.client.deferredCount)
        b.stop()
        b.vault().use { vault ->
            val saved = vault.load()
            saved.refreshKeysAt = 1
            vault.save(saved)
            saved.discard()
        }
        assertEquals(0, b.restart().sync())
        assertEquals(1, b.client.deferredCount)
        a.clock = { time }
        assertEquals(0, a.client.sync()) // Renews the almost-expired list automatically.
        assertEquals(2, a.sent(1).size)
        assertEquals(1, b.restart().sync())
        assertEquals(0, b.client.deferredCount)
        assertEquals(setOf("waiting for Alice", "ready now"), b.client.messages().map { it.text }.toSet())
        assertEquals(0, b.restart().sync())
    }

    @Test
    fun compositeCompanionRejectsChangedClaimsAndStaleOrForgedContactApprovals() =
        scenario(MessageProfile.COMPOSITE) { a, b, c ->
            val phone = a.start()
            val other = b.start()
            val laptop = c.start(false)
            for (distance in listOf(1, MessageProfile.COMPOSITE.signatureBytes)) {
                c.before = { op, request ->
                    if (op == 9) {
                        val index = request.size - distance
                        request[index] = (request[index].toInt() xor 1).toByte()
                    }
                }
                assertThrows(IllegalStateException::class.java) { laptop.requestLink(phone.createLinkInvitation()) }
            }
            c.before = { _, _ -> }
            val qr = phone.createLinkInvitation()
            val answer = laptop.requestLink(qr)
            val claim = c.sent(9).last()
            assertFalse(claim.toString(Charsets.ISO_8859_1).contains(qr.raw(c.profile.invitationBytes).toString(Charsets.ISO_8859_1)))
            phone.approveLink(answer.response, answer.comparison)
            var initial: ByteArray? = null
            c.after = { op, reply -> if (op == 11) initial = reply.copyOf(); reply }
            laptop.finishLink()
            c.after = { _, reply -> reply }
            phone.trustContact(other.accountCode)
            other.trustContact(phone.accountCode)
            other.send(phone.accountCode, "authorised")
            assertEquals(1, laptop.sync())
            val restored = c.restart()
            c.after = { op, reply -> if (op == 11) checkNotNull(initial) else reply }
            assertThrows(IllegalArgumentException::class.java) { restored.sync() }
            for (distance in listOf(1, MessageProfile.COMPOSITE.signatureBytes)) {
                c.after = { op, reply ->
                    if (op == 11) {
                        val index = reply.size - distance
                        reply[index] = (reply[index].toInt() xor 1).toByte()
                    }
                    reply
                }
                assertThrows(IllegalArgumentException::class.java) { restored.sync() }
            }
            assertEquals(0, c.restart().sync())
            assertEquals("authorised", c.client.messages().single().text)
        }

    @Test
    fun duplicateIdWithDifferentContentDoesNotOverwriteOrBlockLaterMessages() = scenario { a, b, _ ->
        connect(a, b)
        val alice = a.client
        val account = b.client.accountCode
        val id = alice.send(account, "conflict")
        alice.send(account, "later")
        b.stop()
        b.vault().use { vault ->
            val saved = vault.load()
            saved.history.merge(listOf(PrivateMessage(id, alice.accountCode, account, alice.deviceCode, 1L, "original")))
            vault.save(saved)
            saved.discard()
        }
        val bob = b.restart()
        assertEquals(1, bob.sync())
        assertEquals(listOf("original", "later"), bob.messages().map { it.text })
        assertEquals(DeliveryIssue.INVALID_CONTENT, b.restart().recentDeliveryIssues.single())
        assertEquals(0, b.client.sync())
    }

    @Test
    fun aLostRosterSubmissionCanExpireAndRecoverWithoutSigningTheOldVersionTwice() = scenario { a, b, _ ->
        connect(a, b)
        val time = System.currentTimeMillis()
        a.clock = { time - DeviceRoster.DAY - 1 }
        a.before = { op, _ -> if (op == 1) throw IOException("offline") }
        assertThrows(IOException::class.java) { a.client.renewDeviceList() }
        a.clock = { time }
        val alice = a.restart()
        assertEquals(0, alice.sync())
        val sent = a.sent(1)
        assertArrayEquals(sent[1], sent[2])
        assertEquals(listOf(1L, 2L, 2L, 3L), sent.map {
            DeviceRoster.signedSnapshot(it.copyOfRange(5, it.size), alice.accountCode, a.profile).version
        })
        alice.send(b.client.accountCode, "back online")
        assertEquals(1, b.client.sync())
        a.restart().disableSync()
    }

    @Test
    fun retiredOrReplacedPairingDoesNotLeaveAnUnpublishablePrimary() = scenario { a, b, c ->
        connect(a, b)
        val phone = a.client
        val companion = c.start(false)
        val first = companion.requestLink(phone.createLinkInvitation())
        // A replacement request on the actual companion supersedes the old claim.
        companion.requestLink(b.client.createLinkInvitation())
        assertThrows(IllegalStateException::class.java) { phone.approveLink(first.response, first.comparison) }
        assertTrue(a.restart().approvedDevices.isEmpty())
        val request = companion.requestLink(a.client.createLinkInvitation())
        val route = a.client.approveLink(request.response, request.comparison)
        companion.finishLink()
        a.client.unlink(route)
        val replacement = Device(2, c.profiles, c.http, c.profile)
        replacement.use {
            val fresh = it.start(false)
            assertThrows(IllegalStateException::class.java) { fresh.requestLink(a.client.createLinkInvitation()) }
        }
        a.client.renewDeviceList()
        a.client.disableSync()
        assertTrue(a.restart().linkedDevices.isEmpty())
        a.client.send(b.client.accountCode, "primary still works")
        assertEquals(1, b.client.sync())
    }

    @Test
    fun previousVaultWithUnconfirmedAdditionCanRemoveItAndKeepExistingHistory() = scenario { a, b, c ->
        val transport = a.channel()
        val keys = DeviceKeys(transport.route, a.profile)
        val primary = LocalSigner(a.profile)
        val root = primary.accountCode
        val home = DeviceCard(keys.route, keys.signer.publicCode)
        val extra = DeviceCard(c.channel().route, LocalSigner(c.profile).publicCode)
        val time = System.currentTimeMillis()
        fun list(version: Long, members: List<DeviceCard>) = primary.signed(
            DeviceRoster(root, version, time + DeviceRoster.DAY, members, a.profile).body(),
        )
        val registered = "PZP2".toByteArray() + 1.toByte() + list(1L, listOf(home))
        assertArrayEquals(byteArrayOf(0), transport.exchange(registered))
        val pending = list(2L, listOf(home, extra))
        val old = PrivateMessage(extra.route, root, b.start().accountCode, home.route, Long.MAX_VALUE, "older record")
        val image = ByteArrayOutputStream()
        // Frozen format 2 layout. It had no pending-addition field or receive time.
        DataOutputStream(image).use { out ->
            fun blob(bytes: ByteArray) { out.writeInt(bytes.size); out.write(bytes) }
            out.writeInt(2)
            out.writeByte(a.profile.version)
            out.write(keys.route.raw(16))
            out.writeBoolean(false)
            keys.signer.save(out)
            out.writeBoolean(true)
            primary.save(out)
            keys.saveUnused(out)
            out.writeBoolean(true)
            blob(root.raw(32))
            out.write(byteArrayOf(0, 0, 1, 0)) // No import, pending publication, no companion intent.
            out.writeInt(0)
            out.writeInt(1)
            blob(pending)
            out.writeInt(1)
            out.writeBoolean(false)
            blob(old.encode())
            out.writeInt(1)
            out.write(extra.route.raw(16))
            out.writeLong(time)
            out.writeInt(0)
            out.write(byteArrayOf(0, 0, 0))
        }
        val decoded = DeviceState.decode(image.toByteArray())
        assertEquals(old, decoded.history.messages().single())
        assertTrue(decoded.history.recent().isEmpty())
        a.vault().use { it.save(decoded) }
        decoded.discard()
        val phone = a.restart()
        phone.unlink(extra.route)
        assertEquals(0, phone.sync())
        assertTrue(a.restart().linkedDevices.isEmpty())
        assertEquals(old, a.client.messages().single())
        a.client.trustContact(b.client.accountCode)
        b.client.trustContact(root)
        b.client.send(root, "recovered")
        assertEquals(1, a.client.sync())
        assertEquals(2, a.restart().messages().size)
    }

    @Test
    fun falseRejectionSurvivesRestartAndRetryUsesTheSameIdAndBytes() = scenario { a, b, _ ->
        connect(a, b)
        a.after = { op, response -> if (op == 4) byteArrayOf(1) else response }
        assertThrows(IllegalStateException::class.java) { a.client.send(b.client.accountCode, "once") }
        val id = checkNotNull(a.client.unconfirmedId)
        assertEquals(1, b.client.sync())
        val restored = a.restart()
        assertEquals(id, restored.unconfirmedId)
        assertThrows(IllegalStateException::class.java) { restored.send(b.client.accountCode, "once") }
        assertEquals(id, restored.retryPending())
        assertArrayEquals(a.sent(4).first(), a.sent(4).last())
        assertEquals(0, b.client.sync())
        assertEquals(id, b.client.messages().single().id)
        assertEquals(id, a.restart().messages().single().id)
    }

    @Test
    fun message8193SurvivesRestartAndOnlyExplicitRetentionRemovesOlderMessages() = scenario { a, b, _ ->
        connect(a, b)
        val alice = a.client
        val recipient = b.client.accountCode
        b.stop()
        b.vault().use { vault ->
            val state = vault.load()
            val earlier = List(8192) {
                PrivateMessage((ByteArray(8) + u64(it + 1L)).code(), alice.accountCode, recipient,
                    alice.deviceCode, it + 1L, "earlier $it")
            }
            state.history.merge(earlier)
            vault.save(state)
            state.discard()
        }
        val id = alice.send(recipient, "message 8193")
        assertEquals(1, b.restart().sync())
        val saved = b.restart().messages()
        assertEquals(8193, saved.size)
        assertEquals("earlier 0", saved.first().text)
        assertEquals(id, saved.last().id)
        assertTrue(b.client.deleteMessage(alice.accountCode, saved.first().id))
        assertFalse(b.client.deleteMessage(alice.accountCode, saved.first().id))
        assertEquals(8192, b.restart().messages().size)
        b.client.setMessageRetention(2)
        alice.send(recipient, "next")
        assertEquals(1, b.restart().sync())
        assertEquals(listOf("message 8193", "next"), b.restart().messages().map { it.text })
        assertEquals(0, b.client.sync())
    }

    @Test
    fun fullByteBudgetKeepsTheDeviceOpenAndDeliveryUnacknowledgedUntilThereIsSpace() = scenario { a, b, _ ->
        connect(a, b)
        val alice = a.client
        val recipient = b.client.accountCode
        val text = "x".repeat(2048)
        fun item(index: Int) = PrivateMessage((ByteArray(8) + u64(index + 1L)).code(), alice.accountCode, recipient,
            alice.deviceCode, index + 1L, text)
        val capacity = PrivateHistory.MAX_BYTES / item(0).storedBytes
        b.stop()
        b.vault().use { vault ->
            val state = vault.load()
            state.history.merge(List(capacity, ::item))
            vault.save(state)
            state.discard()
        }
        val id = alice.send(recipient, text)
        val bob = b.restart()
        assertThrows(HistoryFullException::class.java) { bob.sync() }
        assertEquals(capacity, bob.messages().size)
        assertTrue(b.sent(6).isEmpty())
        assertThrows(HistoryFullException::class.java) { bob.send(alice.accountCode, text) }
        assertFalse(bob.hasUnconfirmedSend)
        assertTrue(bob.deleteMessage(alice.accountCode, item(0).id))
        assertEquals(1, bob.sync())
        assertEquals(id, b.restart().messages().last().id)
        assertEquals(0, b.client.sync())
    }

    @Test
    fun futureSenderTimestampsCannotChooseTheSixteenRecordsTransferredAfterRestart() = scenario { a, b, c ->
        connect(a, b)
        val bob = b.client
        val alice = a.client
        repeat(16) {
            var first = true
            a.clock = {
                if (first) { first = false; Long.MAX_VALUE } else System.currentTimeMillis()
            }
            alice.send(bob.accountCode, "future $it")
        }
        a.clock = System::currentTimeMillis
        assertEquals(16, bob.sync())
        bob.send(alice.accountCode, "really latest")
        val restored = b.restart()
        val earlier = restored.messages()
        assertTrue(earlier.first().timestampSkewed && earlier.first().receivedAt != null)
        assertFalse(earlier.last().timestampSkewed)
        assertEquals("really latest", earlier.last().text)
        val linked = c.start(false)
        val link = linked.requestLink(restored.createLinkInvitation(), true)
        val route = restored.approveLink(link.response, link.comparison, true)
        linked.finishLink()
        assertEquals(16, restored.transferApprovedHistory(route))
        assertEquals(16, linked.sync())
        assertEquals(earlier.drop(1).map { it.id }, linked.messages().map { it.id })
    }

    @Test
    fun serialsSurviveRestartAndPoolRefreshPreservesQueuedMessages() = scenario { a, b, _ ->
        connect(a, b)
        val recipient = b.client.accountCode
        a.client.send(recipient, "before renewal")
        b.stop()
        b.vault().use { vault ->
            val state = vault.load()
            assertEquals(128L, state.keys.lastSerial)
            state.refreshKeysAt = 1
            vault.save(state)
            state.discard()
        }
        b.restart()
        b.after = { op, reply -> if (op == 12) throw IOException("Interrupted key renewal") else reply }
        assertThrows(IOException::class.java) { b.client.sync() }
        assertEquals("before renewal", b.client.messages().single().text)
        assertEquals(0, b.restart().sync())
        b.stop()
        b.vault().use { vault ->
            val state = vault.load()
            assertEquals(256L, state.keys.lastSerial)
            assertEquals(DeviceKeys.CAPACITY, state.keys.remaining)
            state.discard()
        }
        a.client.send(recipient, "after renewal")
        assertEquals(1, b.restart().sync())
        assertEquals(2, b.client.messages().size)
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
        assertThrows(IllegalStateException::class.java) { sender.send(account, "not approved yet") }
        assertFalse(sender.hasUnconfirmedSend)
        b.restart().trustContact(sender.accountCode)
        b.stop()
        // Let a real sender claim a key while the owner is restarting.
        sender.send(account, "offline while uploading")
        val receiver = b.restart()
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
        // The real relay now returns just the signed exclusion to the removed route.
        assertThrows(IllegalStateException::class.java) { c.client.sync() }
        assertTrue(c.client.revoked)
        assertFalse(c.client.syncEnabled)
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
                assertThrows(IllegalStateException::class.java) { state.keys.signer }
            state.discard()
        }
    }
}
