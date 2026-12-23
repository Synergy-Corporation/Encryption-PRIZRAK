package dev.wirepost.prizrak

import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class PrivateMessengerTest {
    private class Rig(val profiles: ByteArray, val http: (String, ByteArray) -> ByteArray) : AutoCloseable {
        var now = System.currentTimeMillis()
        val traffic = mutableListOf<ByteArray>()
        val sessions = Array(4) { connect(it) }
        var filter: (Int, Int, ByteArray) -> ByteArray = { _, _, response -> response }
        var outbound: (Int, Int, ByteArray) -> ByteArray = { _, _, request -> request }
        val alice = endpoint(0, primary = true)
        val bob = endpoint(1, primary = true)
        val laptop = endpoint(2)
        val tablet = endpoint(3)

        init {
            alice.trustContact(bob.accountCode)
            bob.trustContact(alice.accountCode)
        }

        fun connect(index: Int): WsspReviewClient =
            ReviewIdentity(profiles.copyOfRange(index * 144, (index + 1) * 144)).use {
                WsspReviewClient.connect(it, http)
            }

        private fun endpoint(index: Int, primary: Boolean = false): PrivateMessenger {
            val session = sessions[index]
            val channel = PrivateChannel(session.route().code()) { request ->
                // This is the exact application data visible AFTER the outer WSSP decryption.
                traffic.add(request.copyOf())
                val result = session.privateFrame(outbound(index, request[4].toInt(), request.copyOf()))
                traffic.add(result.copyOf())
                filter(index, request[4].toInt(), result)
            }
            // Keep the published v1 wire regression suite explicit as v2 becomes the default.
            return PrivateMessenger(channel, primary, MessageProfile.CLASSIC) { now }
        }

        fun pair(
            phone: PrivateMessenger = alice, companion: PrivateMessenger = laptop,
            share: Boolean = false, wants: Boolean = share,
        ): String {
            val request = companion.requestLink(phone.createLinkInvitation(), wants)
            val id = phone.approveLink(request.response, request.comparison, share)
            companion.finishLink()
            companion.trustContact(if (phone == alice) bob.accountCode else alice.accountCode)
            return id
        }

        fun submissions() = traffic.filter { it.size >= 5 && it.copyOf(5).contentEquals("PZP1".toByteArray() + 4.toByte()) }

        override fun close() {
            listOf(alice, bob, laptop, tablet).forEach { it.close() }
            sessions.forEach { it.close() }
        }
    }

    private fun scenario(test: Rig.() -> Unit) = withReviewService(privateMode = true) { profiles, http ->
        Rig(profiles, http).use { it.test() }
    }

    @Test
    fun privateOneToOneHasNoServerReadableContentOrPlaintextRoute() = scenario {
        assertFalse(alice.syncEnabled)
        assertFalse(bob.syncEnabled)
        val marker = "only approved devices can read this 72e84b80"
        val id = alice.send(bob.accountCode, marker)
        assertEquals(1, bob.sync())
        assertEquals(0, bob.sync())
        assertEquals(id, bob.messages().single().id)
        assertEquals(marker, bob.messages().single().text)
        assertFalse(bob.messages().single().toString().contains(marker))
        assertTrue(traffic.none { String(it, Charsets.ISO_8859_1).contains(marker) })
        assertEquals(1, submissions().single()[5 + BatchHeader.SIZE].toInt())
        assertThrows(IllegalStateException::class.java) { laptop.sync() }
        assertThrows(IllegalStateException::class.java) { sessions[3].diagnosticEcho("diagnostic".toByteArray()) }
    }

    @Test
    fun linkedDevicesReceiveIndependentCopiesAndCanSendWhenPrimaryIsOffline() = scenario {
        alice.send(bob.accountCode, "before linking")
        bob.sync()
        pair()
        pair(bob, tablet)
        assertTrue(alice.syncEnabled)
        assertEquals(0, laptop.sync())
        assertEquals(0, tablet.sync())
        sessions[0].close()
        val id = laptop.send(bob.accountCode, "hello from a companion")
        assertEquals(1, bob.sync())
        assertEquals(1, tablet.sync())
        assertEquals(id, tablet.messages().single().id)
        val submitted = PrivateReader(submissions().last().copyOfRange(5 + BatchHeader.SIZE, submissions().last().size))
        assertEquals(3, submitted.byte())
        val packets = List(3) { submitted.sized() }
        submitted.end()
        assertEquals(3, packets.map { it.copyOfRange(16, 48).code() }.distinct().size)
        assertEquals(3, packets.map { it.copyOfRange(48, 80).code() }.distinct().size)
        assertEquals(3, packets.map { it.copyOfRange(80, it.size - 64).code() }.distinct().size)
        now++
        val reply = tablet.send(alice.accountCode, "reply to both")
        assertEquals(1, laptop.sync())
        sessions[0] = connect(0)
        alice.reconnect(sessions[0])
        assertEquals(2, alice.sync())
        assertEquals(1, bob.sync())
        assertEquals(setOf(id, reply), laptop.messages().map { it.id }.toSet())
        assertEquals(alice.messages().map { it.id }.toSet(), bob.messages().map { it.id }.toSet())
        assertEquals(0, laptop.sync())
    }

    @Test
    fun historyTransferRequiresBothApprovalsIsBoundedAndIsSentOnlyOnce() = scenario {
        val marker = "private archive 49eff804"
        repeat(18) { index ->
            now++
            if (index % 2 == 0) alice.send(bob.accountCode, marker + index) else bob.send(alice.accountCode, marker + index)
            bob.sync()
            alice.sync()
        }
        val id = pair(share = true)
        val second = pair(companion = tablet, share = false, wants = true)
        assertEquals(0, laptop.sync())
        assertThrows(IllegalStateException::class.java) { alice.transferApprovedHistory(second) }
        now++
        bob.send(alice.accountCode, "fresh")
        alice.sync()
        assertEquals(16, alice.transferApprovedHistory(id))
        assertThrows(IllegalStateException::class.java) { alice.transferApprovedHistory(id) }
        assertEquals(17, laptop.sync())
        assertEquals(1, tablet.sync())
        assertEquals("fresh", tablet.messages().single().text)
        assertEquals(16, laptop.messages().count { it.imported })
        assertEquals(marker + 2, laptop.messages().first().text)
        assertEquals("fresh", laptop.messages().last().text)
        assertTrue(traffic.none { String(it, Charsets.ISO_8859_1).contains(marker) })
        assertEquals(0, laptop.sync())
    }

    @Test
    fun wrongComparisonExpiredCancelledOrReusedApprovalCannotLink() = scenario {
        val first = laptop.requestLink(alice.createLinkInvitation())
        assertThrows(IllegalArgumentException::class.java) { alice.approveLink(first.response, "wrong") }
        assertThrows(IllegalStateException::class.java) { alice.approveLink(first.response, first.comparison) }
        val mismatch = laptop.requestLink(alice.createLinkInvitation())
        assertThrows(IllegalArgumentException::class.java) { alice.approveLink(mismatch.response, mismatch.comparison, true) }
        val cancelled = laptop.requestLink(alice.createLinkInvitation())
        alice.cancelLink()
        assertThrows(IllegalStateException::class.java) { alice.approveLink(cancelled.response, cancelled.comparison) }
        val expired = laptop.requestLink(alice.createLinkInvitation())
        now += 120_001
        assertThrows(IllegalArgumentException::class.java) { alice.approveLink(expired.response, expired.comparison) }
        assertFalse(alice.syncEnabled)
        assertThrows(IllegalStateException::class.java) { laptop.finishLink() }
        now -= 120_001
        val valid = laptop.requestLink(alice.createLinkInvitation())
        alice.approveLink(valid.response, valid.comparison)
        laptop.finishLink()
        assertThrows(IllegalStateException::class.java) { alice.approveLink(valid.response, valid.comparison) }
        assertThrows(IllegalStateException::class.java) { laptop.createLinkInvitation() }
        assertThrows(IllegalStateException::class.java) { laptop.disableSync() }
    }

    @Test
    fun unlinkStopsQueuedAndFutureCopiesWithoutErasingAlreadyReadMessages() = scenario {
        val id = pair()
        pair(companion = tablet)
        bob.send(alice.accountCode, "delivered")
        laptop.sync()
        bob.send(alice.accountCode, "queued")
        alice.unlink(id)
        assertThrows(IllegalStateException::class.java) { laptop.sync() }
        assertThrows(IllegalStateException::class.java) { laptop.send(bob.accountCode, "blocked") }
        assertEquals("delivered", laptop.messages().single().text)
        bob.send(alice.accountCode, "tablet only")
        assertEquals(3, tablet.sync())
        alice.disableSync()
        assertFalse(alice.syncEnabled)
        assertThrows(IllegalStateException::class.java) { tablet.sync() }
        bob.send(alice.accountCode, "phone only")
        assertEquals(1, submissions().last()[5 + BatchHeader.SIZE].toInt())
        assertEquals(4, alice.sync())
    }

    @Test
    fun revocationWhileCopiesAreQueuedDoesNotBlockLaterTraffic() = scenario {
        pair()
        laptop.send(bob.accountCode, "from the old laptop")
        alice.unlink(laptop.deviceCode)
        alice.send(bob.accountCode, "from the primary")
        assertEquals(1, bob.sync())
        assertEquals("from the primary", bob.messages().single().text)
        assertEquals(0, alice.sync())
        assertEquals(0, bob.sync())
    }

    @Test
    fun companionClockSkewCannotExtendPrimaryApprovalWindow() {
        var time = 1_700_000_000_000L
        val root = LocalSigner()
        val primary = DeviceApproval(root) { time }
        val secondary = DeviceApproval(null) { time - 65_000 }
        val tooFarBehind = DeviceApproval(null) { time - 120_001 }
        val roster = DeviceRoster(root.publicCode, 1, time + DeviceRoster.DAY, emptyList())
        val device = DeviceKeys(WsspReviewHandshake.random(16).code())
        val invite = primary.invite(roster)
        assertThrows(IllegalArgumentException::class.java) { tooFarBehind.request(invite, device, false) }
        val valid = secondary.request(invite, device, false)
        assertEquals(device.route, primary.approve(roster, valid.response, valid.comparison, false).route)
        val next = primary.invite(roster)
        time += 120_000
        val late = secondary.request(next, device, false)
        assertThrows(IllegalArgumentException::class.java) { primary.approve(roster, late.response, late.comparison, false) }
    }

    @Test
    fun relayCannotSubstituteADeviceKeyOrOneTimeKeyAndCannotRollBackAnObservedList() = scenario {
        val original = sessions[0].privateFrame("PZP1".toByteArray() + 2.toByte() + bob.accountCode.raw(32))
        // Offers rotate between lookups. Match the complete signed roster, not the next offer.
        fun sameRoster(response: ByteArray, expected: ByteArray): Boolean {
            val size = 3 + ((expected[1].toInt() and 255) shl 8) + (expected[2].toInt() and 255)
            return response.size >= size && response.copyOf(size).contentEquals(expected.copyOf(size))
        }
        val before = submissions().size
        for (at in listOf(3 + 53 + 16, original.size - 96, original.lastIndex)) {
            filter = { index, op, answer ->
                if (index == 0 && op == 2 && sameRoster(answer, original)) {
                    answer.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
                } else answer
            }
            assertThrows(IllegalArgumentException::class.java) { alice.send(bob.accountCode, "should never leave") }
        }
        assertEquals(before, submissions().size)
        filter = { _, _, answer -> answer }
        pair(bob, tablet)
        alice.send(bob.accountCode, "learn newer list")
        val newer = sessions[0].privateFrame("PZP1".toByteArray() + 2.toByte() + bob.accountCode.raw(32))
        filter = { _, op, response -> if (op == 2 && sameRoster(response, newer)) original else response }
        assertThrows(IllegalArgumentException::class.java) { alice.send(bob.accountCode, "rollback") }
        assertEquals(before + 1, submissions().size)
    }

    @Test
    fun malformedBatchAndModifiedOrMisroutedCopiesAreRejectedWithoutConsumingGoodCopies() = scenario {
        pair()
        outbound = { _, op, bytes ->
            if (op == 4) bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
            bytes
        }
        assertThrows(IllegalStateException::class.java) { bob.send(alice.accountCode, "withheld") }
        assertTrue(bob.hasUnconfirmedSend)
        assertEquals(0, alice.sync())
        assertEquals(0, laptop.sync())
        outbound = { _, _, bytes -> bytes }
        bob.dismissUnconfirmed(checkNotNull(bob.unconfirmedId))
        bob.send(alice.accountCode, "verified")
        val poll = "PZP1".toByteArray() + 5.toByte()
        val real = sessions[0].privateFrame(poll)
        val other = sessions[2].privateFrame(poll)
        for (bad in listOf(other, real.copyOf(50), real.copyOf().also { it[205] = (it[205].toInt() xor 1).toByte() })) {
            filter = { _, op, response -> if (op == 5) bad else response }
            assertThrows(IllegalArgumentException::class.java) { alice.sync() }
            assertTrue(alice.messages().isEmpty())
        }
        filter = { _, _, answer -> answer }
        assertEquals(1, alice.sync())
        assertEquals(1, laptop.sync())
        assertEquals("verified", alice.messages().single().text)
    }

    @Test
    fun lostPublishAndReceiptRepliesDoNotDuplicateMessagesOrReencryptPlaintext() = scenario {
        filter = { _, op, response -> if (op == 4) throw IOException("simulated lost confirmation") else response }
        assertThrows(IOException::class.java) { alice.send(bob.accountCode, "once") }
        assertTrue(alice.hasUnconfirmedSend)
        assertTrue(alice.messages().isEmpty())
        filter = { _, _, response -> response }
        sessions[0].rotate()
        val id = alice.retryPending()
        assertArrayEquals(submissions().first(), submissions().last())
        assertEquals(id, alice.messages().single().id)
        outbound = { _, op, packet -> if (op == 6) throw IOException("dropped receipt") else packet }
        assertThrows(IOException::class.java) { bob.sync() }
        outbound = { _, _, packet -> packet }
        assertEquals(0, bob.sync())
        assertEquals(id, bob.messages().single().id)
        assertEquals(0, bob.sync())
    }

    @Test
    fun senderQuotaStopsTheWholeBatchUntilTheOfflineDeviceReturns() = scenario {
        pair()
        val quota = DeviceKeys.CAPACITY / 2
        repeat(quota) {
            bob.send(alice.accountCode, "offline $it")
            alice.sync()
        }
        assertThrows(IllegalStateException::class.java) { bob.send(alice.accountCode, "no fallback") }
        assertEquals(quota, submissions().size)
        assertEquals(quota, laptop.sync())
        assertEquals(0, alice.sync())
        bob.send(alice.accountCode, "resumed")
        assertEquals(1, alice.sync())
        assertEquals(1, laptop.sync())
    }

    @Test
    fun fullDeferredBufferLeavesOverflowOnRelayAndStillDeliversFromAnotherContact() = scenario {
        PrivateMessenger.primary(sessions[3], MessageProfile.CLASSIC).use { carol ->
            carol.trustContact(bob.accountCode)
            bob.trustContact(carol.accountCode)
            var waitingForAlice = false
            outbound = { index, op, frame ->
                waitingForAlice = index == 1 && op == 2 && frame.copyOfRange(5, frame.size).code() == alice.accountCode
                frame
            }
            filter = { _, _, reply -> if (waitingForAlice) byteArrayOf(1, 1) else reply }
            repeat(DeviceState.MAX_DEFERRED) { alice.send(bob.accountCode, "delayed $it") }
            assertEquals(0, bob.sync())
            assertEquals(DeviceState.MAX_DEFERRED, bob.deferredCount)
            alice.send(bob.accountCode, "one more")
            carol.send(bob.accountCode, "next in line")
            assertEquals(1, bob.sync())
            assertEquals("next in line", bob.messages().single().text)
            assertEquals(0, bob.sync())
            filter = { _, _, reply -> reply }
            assertEquals(DeviceState.MAX_DEFERRED + 1, bob.sync())
            assertEquals(0, bob.deferredCount)
            assertEquals(0, bob.sync())
            assertEquals(DeviceState.MAX_DEFERRED + 2, bob.messages().map { it.id }.distinct().size)
            assertTrue(bob.recentDeliveryIssues.isEmpty())
        }
    }

    @Test
    fun expiredSignedListsAndUnknownContactsBlockSending() = scenario {
        assertThrows(IllegalStateException::class.java) { alice.send(alice.accountCode, "no") }
        assertThrows(IllegalArgumentException::class.java) { alice.send(bob.accountCode, "x".repeat(2049)) }
        assertThrows(IllegalArgumentException::class.java) { alice.send(bob.accountCode, "") }
        now += DeviceRoster.DAY + 1
        assertThrows(IllegalStateException::class.java) { alice.send(bob.accountCode, "expired") }
        assertTrue(submissions().isEmpty())
        now -= DeviceRoster.DAY + 1
        alice.send(bob.accountCode, "clock corrected")
        assertEquals(1, bob.sync())
    }

    @Test
    fun replayOfAConsumedCopyCannotReuseItsDecryptionKey() = scenario {
        alice.send(bob.accountCode, "1")
        val old = sessions[1].privateFrame("PZP1".toByteArray() + 5.toByte())
        alice.send(bob.accountCode, "2")
        assertEquals(2, bob.sync())
        filter = { _, op, response -> if (op == 5) old else response }
        assertThrows(IllegalStateException::class.java) { bob.sync() }
        assertEquals(2, bob.messages().size)
    }
}
