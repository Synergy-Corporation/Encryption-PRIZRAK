package dev.wirepost.prizrak

import java.io.IOException
import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(WsspPrototypeV2Only::class)
class WsspNodeInteropTest {
    @Test
    fun kotlinAndNodeAuthenticateAndRotateTwice() = withReviewService { profile, http ->
        val sent = mutableListOf<Pair<Int, Long>>()
        val received = mutableListOf<Pair<Int, Long>>()
        fun counters(bytes: ByteArray) = ByteBuffer.wrap(bytes).run { getInt(28) to getLong(32) }
        ReviewIdentity(profile).use { identity ->
            WsspReviewClient.connect(identity) { path, request ->
                val response = http(path, request)
                if (path != WsspReviewHandshake.HELLO) {
                    sent += counters(request)
                    received += counters(response)
                }
                response
            }.use { client ->
                val data = "test-only sync".toByteArray()
                val msg = WsspReviewHandshake.random(16)
                assertArrayEquals(data, client.diagnosticEcho(data, msg))
                assertArrayEquals(data, client.diagnosticEcho(data, msg))
                client.rotate()
                assertArrayEquals(data, client.diagnosticEcho(data))
                client.rotate()
                assertArrayEquals(data, client.diagnosticEcho(data))
                assertEquals(2, client.epoch)
            }
        }
        val expected = listOf(0 to 1L, 0 to 2L, 0 to 3L, 0 to 4L, 1 to 1L, 1 to 2L, 2 to 1L)
        assertEquals(expected, sent)
        assertEquals(expected, received)
    }

    @Test
    fun rejectsUnknownServerOrChangedHelloBeforeProof() = withReviewService { profile, http ->
        for (offset in listOf(-1, 0, 5, 6, 54, 98, 110, 173)) {
            val bytes = profile.copyOf()
            if (offset == -1) bytes[0] = (bytes[0].toInt() xor 1).toByte()
            var calls = 0
            ReviewIdentity(bytes).use { identity ->
                assertThrows(Exception::class.java) {
                    WsspReviewClient.connect(identity) { path, request ->
                        calls++
                        val response = http(path, request)
                        if (offset >= 0) response[offset] = (response[offset].toInt() xor 1).toByte()
                        response
                    }
                }
            }
            assertEquals(1, calls)
        }
    }

    @Test
    fun wrongDeviceKeyAccountOrIdNeverActivatesSession() = withReviewService { profile, http ->
        for (offset in listOf(32, 48, 80, 112)) {
            val changed = profile.copyOf()
            changed[offset] = (changed[offset].toInt() xor 1).toByte()
            ReviewIdentity(changed).use { identity ->
                val failure = assertThrows(IllegalStateException::class.java) {
                    WsspReviewClient.connect(identity, http)
                }
                assertTrue(failure.message.orEmpty().contains("HTTP 400"))
            }
        }
    }

    @Test
    fun lostOrModifiedRotationReplyDiscardsSessionAndRequiresFreshHandshake() = withReviewService { profile, http ->
        ReviewIdentity(profile).use { identity ->
            for (drop in listOf(true, false)) {
                var calls = 0
                val client = WsspReviewClient.connect(identity) { path, request ->
                    calls++
                    val reply = http(path, request)
                    if (path == WsspReviewHandshake.UPDATE) {
                        if (drop) throw IOException("simulated loss")
                        reply[reply.lastIndex] = (reply.last().toInt() xor 1).toByte()
                    }
                    reply
                }
                assertThrows(Exception::class.java) { client.rotate() }
                assertEquals(0, client.epoch)
                assertThrows(IllegalStateException::class.java) { client.diagnosticEcho(byteArrayOf(1)) }
                assertEquals(3, calls)
            }
            WsspReviewClient.connect(identity, http).use { client ->
                assertArrayEquals(byteArrayOf(2), client.diagnosticEcho(byteArrayOf(2)))
            }
        }
    }

    @Test
    fun staleResponseCannotSatisfyNewRequest() = withReviewService { profile, http ->
        ReviewIdentity(profile).use { identity ->
            var prior: ByteArray? = null
            val client = WsspReviewClient.connect(identity) { path, request ->
                val reply = http(path, request)
                if (path == WsspReviewHandshake.RPC) prior ?: reply.also { prior = it } else reply
            }
            client.diagnosticEcho(byteArrayOf(1))
            assertThrows(IllegalArgumentException::class.java) { client.diagnosticEcho(byteArrayOf(1)) }
            assertThrows(IllegalStateException::class.java) { client.diagnosticEcho(byteArrayOf(2)) }
        }
    }
}
