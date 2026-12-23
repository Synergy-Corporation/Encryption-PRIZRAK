package dev.wirepost.prizrak

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Typeface
import android.view.Gravity
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.CheckBox
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.text.DateFormat
import java.util.Date

/**
 * Embeddable debug views. The host supplies camera pixels to pairingScan and performs
 * network operations off the UI thread. Only the QR and the current decision are displayed.
 */
class PairingPanel private constructor(context: Context) : ScrollView(context) {
    private val body = LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(20), dp(20), dp(20), dp(24))
    }

    init {
        isSaveEnabled = false
        setBackgroundColor(Color.rgb(20, 21, 35))
        addView(body, LayoutParams(MATCH_PARENT, WRAP_CONTENT))
    }

    private fun dp(n: Int) = (n * resources.displayMetrics.density + 0.5f).toInt()

    private fun label(value: String, size: Float = 16f, accent: Boolean = false): TextView {
        val label = TextView(context).apply {
            text = value
            textSize = size
            setTextColor(if (accent) GOLD else Color.WHITE)
            setPadding(0, 0, 0, dp(12))
        }
        body.addView(label, MATCH_PARENT, WRAP_CONTENT)
        return label
    }

    private fun comparison(qr: PairingQr) {
        label(qr.displayCode.split(' ').chunked(4).joinToString("\n") { it.joinToString(" ") }, 18f, true)
            .apply { typeface = Typeface.MONOSPACE; gravity = Gravity.CENTER }
    }

    private fun choice(caption: String) = CheckBox(context).also {
        it.text = caption
        it.isChecked = false
        it.isSaveEnabled = false
        it.minHeight = dp(48)
        it.setTextColor(Color.WHITE)
        it.buttonTintList = android.content.res.ColorStateList.valueOf(GOLD)
        body.addView(it, MATCH_PARENT, WRAP_CONTENT)
    }

    private fun action(caption: String, primary: Boolean = false) = Button(context).also {
        it.text = caption
        it.isAllCaps = false
        it.minHeight = dp(48)
        it.setTextColor(if (primary) Color.BLACK else Color.WHITE)
        it.setBackgroundColor(if (primary) GOLD else Color.TRANSPARENT)
        body.addView(it, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(12) })
    }

    companion object {
        private val GOLD = Color.rgb(255, 216, 139)

        fun show(context: Context, qr: PairingQr, cancel: () -> Unit): PairingPanel =
            PairingPanel(context).apply {
                label(if (qr.invitation) "Link a device" else "Confirm on your primary device", 23f)
                val multiple = qr.frameCount > 1
                label(if (multiple) "Scan every QR frame on the other device. Then compare all 16 groups."
                    else "Scan this QR on the other device. Compare all eight groups on both screens.")
                var index = 0
                val image = object : ImageView(context) {
                    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
                        val side = resolveSize(dp(320), widthMeasureSpec).coerceAtMost(2048)
                        setMeasuredDimension(side, side)
                    }

                    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
                        super.onSizeChanged(w, h, oldw, oldh)
                        if (w > 0) refresh()
                    }

                    fun refresh() {
                        // Render whole modules at the final display size, avoiding blurred edges.
                        val side = width.coerceIn(192, 2048)
                        setImageBitmap(Bitmap.createBitmap(qr.render(side, index), side, side, Bitmap.Config.ARGB_8888))
                    }
                }
                image.contentDescription = "Wirepost pairing QR code"
                body.addView(image, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
                    gravity = Gravity.CENTER_HORIZONTAL
                    bottomMargin = dp(16)
                })
                if (multiple) {
                    val count = label("Frame 1 of ${qr.frameCount}", accent = true)
                    action("Next QR frame").setOnClickListener {
                        index = (index + 1) % qr.frameCount
                        count.text = "Frame ${index + 1} of ${qr.frameCount}"
                        image.refresh()
                    }
                }
                comparison(qr)
                if (qr.invitation) label("The invitation expires in two minutes.")
                else label(if (qr.requestsHistory) "Recent history requested." else "Only new messages requested.")
                action("Cancel linking").setOnClickListener { cancel() }
            }

        /** Only a deliberate comparison unlocks approval. History requires a separate action on each side. */
        fun review(
            context: Context, scan: PairingQr, cancel: () -> Unit, confirm: (includeHistory: Boolean) -> Unit,
        ): PairingPanel = PairingPanel(context).apply {
            label(if (scan.invitation) "Check the primary device" else "Approve this device", 23f)
            label("Compare every group with the other screen. Cancel if anything differs.")
            comparison(scan)
            val match = choice("I checked both screens and every group matches")
            val history = if (scan.invitation || scan.requestsHistory) {
                label("By default, only new messages will sync. Both devices must agree to share earlier messages.")
                choice(if (scan.invitation) "Request up to 16 earlier messages" else "Share up to 16 earlier messages")
            } else {
                label("This device requested new messages only.")
                null
            }
            val accept = action(if (scan.invitation) "Show my reply QR" else "Approve link", true)
            val dismiss = action("Cancel linking")
            accept.isEnabled = false
            accept.alpha = 0.48f
            match.setOnCheckedChangeListener { _, checked ->
                accept.isEnabled = checked
                accept.alpha = if (checked) 1f else 0.48f
            }
            fun finish() {
                match.isEnabled = false
                history?.isEnabled = false
                accept.isEnabled = false
                dismiss.isEnabled = false
            }
            accept.setOnClickListener {
                if (accept.isEnabled && match.isChecked && match.isEnabled) {
                    finish()
                    confirm(history?.isChecked == true)
                }
            }
            dismiss.setOnClickListener {
                if (dismiss.isEnabled) {
                    finish()
                    cancel()
                }
            }
        }

        /** The host confirms a change before calling setDevicePaused or unlink. */
        fun devices(context: Context, devices: List<LinkedDeviceInfo>, reviewRemoval: (String) -> Unit): PairingPanel =
            devices(context, devices, null, reviewRemoval)

        fun devices(
            context: Context, devices: List<LinkedDeviceInfo>, reviewPause: ((String, Boolean) -> Unit)?,
            reviewRemoval: (String) -> Unit,
        ): PairingPanel =
            PairingPanel(context).apply {
                label("Linked devices", 23f)
                if (devices.isEmpty()) label("Sync is off. New messages stay on this device.")
                val date = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                for (device in devices) {
                    label("Device ${device.deviceCode.takeLast(8)}", 18f, true)
                    label("Approved ${date.format(Date(device.approvedAtMillis))}")
                    label(if (device.historyAllowed) "Recent history allowed at linking" else "New messages only")
                    when (device.keyStatus) {
                        DeviceKeyStatus.EXPIRING -> label("Open the linked device now to renew its keys.", accent = true)
                        DeviceKeyStatus.NEEDS_SYNC -> label("Sync the linked device to refresh keys and free mailbox space.", accent = true)
                        DeviceKeyStatus.UNKNOWN -> label("Refresh to check delivery keys.")
                        DeviceKeyStatus.READY -> Unit
                    }
                    if (device.paused) label("Paused. This device will miss new messages until you resume delivery.", accent = true)
                    if (reviewPause != null) {
                        label("Messages sent during a pause won’t be copied to this device later. Unlink a lost device instead.")
                        action(if (device.paused) "Review resume" else "Review pause").apply {
                            isEnabled = !device.paused || device.keyStatus == DeviceKeyStatus.READY ||
                                device.keyStatus == DeviceKeyStatus.EXPIRING
                            setOnClickListener { reviewPause(device.deviceCode, !device.paused) }
                        }
                    }
                    action("Review removal").setOnClickListener { reviewRemoval(device.deviceCode) }
                }
            }
    }
}
