package dev.wirepost.prizrak

import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The desktop and Android object graphs never share private messaging material. */
@OptIn(WsspPrototypeV2Only::class)
@RunWith(AndroidJUnit4::class)
class PrivateDeviceLinkInstrumentedTest {
    @Test
    fun companionDecryptsHistoryAndNewMessagesAndRepliesToIndependentDesktopClient() {
        val args = InstrumentationRegistry.getArguments()
        val invitation = args.getString("pairing").orEmpty()
        assumeTrue("Run via the private Android bridge", invitation.isNotBlank())
        val profile = Base64.decode(requireNotNull(args.getString("wsspTestProfile")), Base64.NO_WRAP)
        val port = requireNotNull(args.getString("wsspTestPort")).toInt()
        val approval = InstrumentationRegistry.getInstrumentation()
        check(WsspProviderPolicyV2.evaluate(Build.VERSION.SDK_INT, WsspPrototypeV2.runtimeSupport(instrumentedEd25519)).isAllowed)
        val session = ReviewIdentity(profile, instrumentedEd25519).use {
            profile.fill(0)
            WsspReviewClient.connect(it, WsspReviewClient.loopback(port))
        }
        session.use {
            PrivateMessenger.companionDevice(session).use { device ->
                val link = device.requestLink(invitation, requestHistory = true)
                approval.sendStatus(2, Bundle().apply { putString("linkRequest", link.response + "." + link.comparison) })
                val deadline = SystemClock.elapsedRealtime() + 45_000
                while (true) {
                    try {
                        device.finishLink()
                        break
                    } catch (pending: IllegalStateException) {
                        if (SystemClock.elapsedRealtime() >= deadline) throw pending
                        SystemClock.sleep(250)
                    }
                }
                device.trustContact(requireNotNull(args.getString("verifiedContact")))
                approval.sendStatus(2, Bundle().apply { putString("linkReady", "yes") })
                while (device.messages().size < 2 && SystemClock.elapsedRealtime() < deadline) {
                    device.sync()
                    if (device.messages().size < 2) SystemClock.sleep(250)
                }
                val records = device.messages()
                assertEquals(2, records.size)
                val old = records.single { it.imported }
                val live = records.single { !it.imported }
                assertEquals(old.from, live.from)
                session.rotate()
                device.send(live.from, digest((old.text + live.text).toByteArray()).code())
            }
        }
    }
}
