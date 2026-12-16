package dev.wirepost.prizrak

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
        val context = approval.targetContext
        val slot = "review_" + WsspReviewHandshake.random(12).displayCode().replace(" ", "").lowercase() + "_companion"
        val fresh = try {
            AndroidPrivateDevice.create(context, slot, profile, port, primary = false, profile = instrumentedMessageProfile())
        } finally { profile.fill(0) }
        fresh.use { endpoint ->
            val device = endpoint.messenger
            val scan = ReviewQrFrame.scan(device, invitation)
            val display = checkNotNull(args.getString("primaryCode")).raw(device.profile.comparisonBytes).displayCode()
            val link = device.replyToInvitation(scan, display, requestHistory = true)
            approval.sendStatus(2, Bundle().apply { putString("linkRequest", ReviewQrFrame.pack(link) + "." + link.displayCode) })
            val deadline = SystemClock.elapsedRealtime() + 60_000
            while (true) {
                try {
                    device.finishLink()
                    break
                } catch (pending: IllegalStateException) {
                    if (SystemClock.elapsedRealtime() >= deadline) throw pending
                    SystemClock.sleep(250)
                }
            }
            device.trustContact(requireNotNull(args.getString("verifiedContact")), "review-contact")
            approval.sendStatus(2, Bundle().apply { putString("linkReady", "yes") })
            while (device.messages().size < 2 && SystemClock.elapsedRealtime() < deadline) {
                device.sync()
                if (device.messages().size < 2) SystemClock.sleep(250)
            }
            assertEquals(2, device.messages().size)
        }
        // Re-open without the original enrolment or invitation, then verify the restored records offline.
        AndroidPrivateDevice.restore(context, slot, instrumentedMessageProfile()).use { restored ->
            val device = restored.messenger
            val records = device.messages()
            assertEquals(2, records.size)
            val old = records.single { it.imported }
            val live = records.single { !it.imported }
            assertEquals(old.from, live.from)
            assertEquals(ContactKeyStatus.VERIFIED, device.contactKeyStatus("review-contact", live.from))
            restored.reconnect(port)
            restored.rotateTransport()
            device.sendVerified("review-contact", live.from, digest((old.text + live.text).toByteArray()).code())
        }
        cleanTestVault(context, slot)
    }
}
