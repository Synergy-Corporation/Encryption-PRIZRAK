package dev.wirepost.prizrak

import android.os.Build
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The host test runner provisions one fake device and a trusted pin outside of HTTP. */
@OptIn(WsspPrototypeV2Only::class)
@RunWith(AndroidJUnit4::class)
class WsspBackendHttpRoundTripInstrumentedTest {
    @Test
    fun authenticatesRotatesAndExchangesMessages() = withFixture { identity, http ->
        WsspReviewClient.connect(identity, http).use { client ->
            val data = "fake Android sync".toByteArray()
            assertArrayEquals(data, client.diagnosticEcho(data))
            client.rotate()
            assertEquals(1, client.epoch)
            assertArrayEquals(data, client.diagnosticEcho(data))
        }
    }

    @Test
    fun alteredHelloNeverReceivesDeviceProof() = withFixture { identity, http ->
        var calls = 0
        assertThrows(Exception::class.java) {
            WsspReviewClient.connect(identity) { path, bytes ->
                val result = http(path, bytes)
                calls++
                result[result.lastIndex] = (result.last().toInt() xor 1).toByte()
                result
            }
        }
        assertEquals(1, calls)
    }

    @Test
    fun lostUpdateReplyClosesOldSessionAndAllowsNewHandshake() = withFixture { identity, http ->
        val original = WsspReviewClient.connect(identity) { path, bytes ->
            val response = http(path, bytes)
            if (path == WsspReviewHandshake.UPDATE) throw IOException("simulated loss")
            response
        }
        assertThrows(IOException::class.java) { original.rotate() }
        assertThrows(IllegalStateException::class.java) { original.diagnosticEcho(byteArrayOf(9)) }
        WsspReviewClient.connect(identity, http).use { fresh ->
            assertArrayEquals(byteArrayOf(1), fresh.diagnosticEcho(byteArrayOf(1)))
        }
    }

    private fun withFixture(run: (ReviewIdentity, (String, ByteArray) -> ByteArray) -> Unit) {
        val args = InstrumentationRegistry.getArguments()
        val profile = args.getString("wsspTestProfile").orEmpty()
        assumeTrue("Use the isolated emulator runner to provision the test device", profile.isNotBlank())
        val gate = WsspProviderPolicyV2.evaluate(Build.VERSION.SDK_INT, WsspPrototypeV2.runtimeSupport(instrumentedEd25519))
        check(gate.isAllowed) { gate.reason }
        val port = requireNotNull(args.getString("wsspTestPort")).toInt()
        val provision = Base64.decode(profile, Base64.NO_WRAP)
        val identity = ReviewIdentity(provision, instrumentedEd25519)
        provision.fill(0)
        identity.use { run(it, WsspReviewClient.loopback(port)) }
    }
}
