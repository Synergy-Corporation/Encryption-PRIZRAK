package dev.wirepost.prizrak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Two complete accounts. Measure real WSSP HTTP bodies, including encryption overhead. */
@OptIn(WsspPrototypeV2Only::class)
class CompositeDeliveryTest {
    @Test
    fun nineCopiesAndFullHistoryFitWithNoWeakerPathOrPartialCommit() =
        withReviewPort(privateMode = true, fullRoster = true) { profiles, port ->
            val v3 = MessageProfile.COMPOSITE
            val loopback = WsspReviewClient.loopback(port)
            val requests = mutableListOf<Int>()
            val responses = mutableListOf<Int>()
            val sessions = mutableListOf<WsspReviewClient>()
            val endpoints = mutableListOf<PrivateMessenger>()
            var tamper = false
            var invalidBatches = 0
            try {
                repeat(10) { i ->
                    val session = ReviewIdentity(profiles.copyOfRange(i * 144, i * 144 + 144)).use {
                        WsspReviewClient.connect(it) { path, data ->
                            requests.add(data.size)
                            loopback(path, data).also { bytes -> responses.add(bytes.size) }
                        }
                    }
                    sessions.add(session)
                    val channel = PrivateChannel(session.route().code()) { frame ->
                        assertEquals("PZP3", String(frame, 0, 4, Charsets.US_ASCII))
                        if (tamper && frame[4].toInt() == 4) {
                            // Both failures are on the last copy, after eight earlier ones were checked.
                            for (pos in listOf(frame.size - v3.signatureBytes, frame.lastIndex)) {
                                val bad = frame.copyOf()
                                bad[pos] = (bad[pos].toInt() xor 1).toByte()
                                assertTrue(session.privateFrame(bad).contentEquals(byteArrayOf(1)))
                                invalidBatches++
                            }
                            tamper = false
                        }
                        session.privateFrame(frame)
                    }
                    endpoints.add(PrivateMessenger(channel, i == 0 || i == 5, v3))
                }
                val alice = endpoints.first()
                val bob = endpoints[5]
                alice.trustContact(bob.accountCode)
                bob.trustContact(alice.accountCode)
                val earlier = List(16) { "prior-$it".padEnd(2048, 'x') }
                for (message in earlier) bob.send(alice.accountCode, message)
                assertEquals(16, alice.sync())
                for (i in 1..9) {
                    if (i == 5) continue
                    val primary = if (i < 5) alice else bob
                    val companion = endpoints[i]
                    val request = companion.requestLink(primary.createLinkInvitation(), i == 4)
                    primary.approveLink(request.response, request.comparison, i == 4)
                    companion.finishLink()
                    companion.trustContact(if (i < 5) bob.accountCode else alice.accountCode)
                }
                assertEquals(4, alice.linkedDevices.size)
                assertEquals(4, bob.linkedDevices.size)
                val linked = endpoints[4]
                assertEquals(16, alice.transferApprovedHistory(linked.deviceCode))
                assertEquals(16, linked.sync())
                assertTrue(linked.messages().all { it.imported })
                assertEquals(earlier.toSet(), linked.messages().map { it.text }.toSet())
                assertThrows(IllegalStateException::class.java) { alice.transferApprovedHistory(linked.deviceCode) }
                tamper = true
                val live = "v3".padEnd(2048, 'z')
                val id = alice.send(bob.accountCode, live)
                assertFalse(tamper)
                assertEquals(2, invalidBatches)
                for (recipient in endpoints.drop(1)) {
                    assertEquals(1, recipient.sync())
                    assertEquals(live, recipient.messages().single { it.id == id }.text)
                    assertEquals(0, recipient.sync())
                }
                assertTrue(62_114 in requests)  // One maximum-sized nine-copy submission.
                assertEquals(64_556, requests.max()) // Fourteen offers including signed serials and expiry.
                assertTrue(38_528 in responses) // Five-device roster with all offers.
                assertEquals(54_748, responses.max()) // Maximum history and a five-device sender roster.
                assertTrue((requests + responses).all { it <= 65_536 })
            } finally {
                endpoints.forEach { it.close() }
                sessions.forEach { it.close() }
            }
        }
}
