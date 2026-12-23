package dev.wirepost.prizrak

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.ContextThemeWrapper
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.ImageView
import android.widget.TextView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PairingPanelInstrumentedTest {
    private val runner = InstrumentationRegistry.getInstrumentation()

    private fun onScreen(test: (ContextThemeWrapper) -> Unit) {
        var result: Result<Unit>? = null
        runner.runOnMainSync {
            result = runCatching { test(ContextThemeWrapper(runner.targetContext, android.R.style.Theme_Material_NoActionBar)) }
        }
        checkNotNull(result).getOrThrow()
    }

    private fun children(view: View): List<View> =
        if (view is ViewGroup) (0 until view.childCount).flatMap { children(view.getChildAt(it)) } else listOf(view)

    private fun layout(view: View, widthDp: Int) {
        fun px(value: Int) = (value * view.resources.displayMetrics.density).toInt()
        view.measure(View.MeasureSpec.makeMeasureSpec(px(widthDp), View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(px(620), View.MeasureSpec.EXACTLY))
        view.layout(0, 0, view.measuredWidth, view.measuredHeight)
    }

    @Test
    fun qrRenderedOnSmallAndWideScreensCanBeReadLocally() = renderProofs(MessageProfile.HYBRID)

    @Test
    fun allCompositeFramesFitAndStayReadableOnBothScreenSizes() = renderProofs(MessageProfile.COMPOSITE)

    private fun renderProofs(profile: MessageProfile) {
        val owner = LocalSigner(profile)
        val clock = System.currentTimeMillis()
        val approval = DeviceApproval(owner, profile) { clock }
        val roster = DeviceRoster(owner.accountCode, 1L, clock + DeviceRoster.DAY, emptyList(), profile)
        val companion = DeviceApproval(null, profile) { clock }
        val keys = DeviceKeys(ByteArray(16).code(), profile)
        val invitation = approval.invitationQr(approval.invite(roster))
        val reply = companion.responseQr(companion.request(invitation.payload, keys, true).response)
        owner.discard()
        keys.signer.discard()
        for (qr in listOf(invitation, reply)) for (width in listOf(320, 720)) {
            lateinit var screen: PairingPanel
            lateinit var image: ImageView
            onScreen { context ->
                screen = PairingPanel.show(context, qr) {}
                layout(screen, width)
                image = children(screen).filterIsInstance<ImageView>().single()
                assertEquals(image.width, image.height)
                assertTrue(image.width in 192..screen.width)
            }
            val frame = Bitmap.createBitmap(image.width, image.height, Bitmap.Config.ARGB_8888)
            val pixels = IntArray(frame.width * frame.height)
            assertEquals(if (profile.composite) 8 else 1, qr.frameCount)
            repeat(qr.frameCount) { index ->
                onScreen {
                    if (index > 0) children(screen).filterIsInstance<Button>()
                        .single { it.text == "Next QR frame" }.performClick()
                    image.draw(Canvas(frame))
                }
                frame.getPixels(pixels, 0, frame.width, 0, 0, frame.width, frame.height)
                assertTrue(pixels.all { it == android.graphics.Color.BLACK || it == android.graphics.Color.WHITE })
                assertEquals(qr.part(index), PairingQr.decode(pixels, frame.width, frame.height))
            }
        }
    }

    @Test
    fun bothSidesRequireAnExplicitComparisonAndSeparateHistoryConsent() = onScreen { context ->
        for ((invitation, history) in listOf(true to false, false to false, false to true)) {
            val qr = PairingQr("", invitation, history, ByteArray(16).code())
            val choices = mutableListOf<Boolean>()
            val screen = PairingPanel.review(context, qr, { error("Unexpected cancel") }) { choices.add(it) }
            layout(screen, 320)
            val views = children(screen)
            val checks = views.filterIsInstance<CheckBox>()
            assertEquals(if (invitation || history) 2 else 1, checks.size)
            assertTrue(checks.none { it.isChecked })
            val approve = views.filterIsInstance<Button>().first { it !is CheckBox }
            assertFalse(approve.isEnabled)
            approve.performClick()
            assertTrue(choices.isEmpty())
            checks.first().performClick()
            assertTrue(approve.isEnabled)
            if (history) checks.last().performClick()
            approve.performClick()
            approve.performClick()
            assertEquals(listOf(history), choices)
        }
    }

    @Test
    fun deviceWarningsAndPauseChoicesRequireASeparateDecision() = onScreen { context ->
        val code = ByteArray(16).code()
        for (width in listOf(320, 720)) for (status in DeviceKeyStatus.entries) {
            val decisions = mutableListOf<Pair<String, Boolean>>()
            val paused = status != DeviceKeyStatus.EXPIRING
            val device = LinkedDeviceInfo(code, 1700000000000L, false, paused, status)
            val screen = PairingPanel.devices(context, listOf(device), { route, value -> decisions.add(route to value) }) {
                error("Unexpected removal")
            }
            layout(screen, width)
            val views = children(screen)
            val labels = views.filterIsInstance<TextView>().map { it.text.toString() }
            assertTrue(labels.any { it.contains("won’t be copied") })
            if (status == DeviceKeyStatus.EXPIRING) assertTrue(labels.any { it.contains("renew its keys") })
            if (status == DeviceKeyStatus.NEEDS_SYNC) assertTrue(labels.any { it.contains("free mailbox space") })
            val review = views.filterIsInstance<Button>().single { it.text == if (paused) "Review resume" else "Review pause" }
            assertTrue(decisions.isEmpty())
            if (status == DeviceKeyStatus.UNKNOWN || status == DeviceKeyStatus.NEEDS_SYNC) assertFalse(review.isEnabled)
            else {
                assertTrue(review.isEnabled)
                review.performClick()
                assertEquals(listOf(code to !paused), decisions)
            }
        }
    }

    @Test
    fun cancellationAndReviewingRemovalNeverImplyConsent() = onScreen { context ->
        val qr = PairingQr("", true, false, ByteArray(16).code())
        var cancelled = false
        val approval = PairingPanel.review(context, qr, { cancelled = true }) { error("Approval after cancel") }
        val buttons = children(approval).filterIsInstance<Button>().filterNot { it is CheckBox }
        buttons.last().performClick()
        assertTrue(cancelled)
        assertFalse(buttons.first().isEnabled)
        val device = LinkedDeviceInfo(ByteArray(16).code(), 1700000000000L, false)
        var removal: String? = null
        val list = PairingPanel.devices(context, listOf(device)) { removal = it }
        layout(list, 720)
        assertTrue(children(list).filterIsInstance<TextView>().any { it.text == "New messages only" })
        assertTrue(removal == null)
        children(list).filterIsInstance<Button>().single().performClick()
        assertEquals(device.deviceCode, removal)
    }
}
