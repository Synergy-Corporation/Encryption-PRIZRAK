package dev.wirepost.prizrak

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel

/** Signed, short-lived public pairing data. Compare the code on the other device before accepting. */
class PairingQr internal constructor(
    internal val payload: String,
    val invitation: Boolean,
    val requestsHistory: Boolean,
    internal val comparison: String,
) {
    val displayCode: String = comparison.raw(16).displayCode()

    /** Square ARGB pixels with the QR quiet zone intact. */
    fun render(side: Int): IntArray {
        require(side in 192..2048)
        val matrix = QRCodeWriter().encode(PREFIX + payload, BarcodeFormat.QR_CODE, side, side,
            mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M))
        return IntArray(side * side) { if (matrix[it % side, it / side]) 0xff000000.toInt() else -1 }
    }

    override fun toString() = "PairingQr(redacted)"

    internal companion object {
        private const val PREFIX = "WIREPOST-LINK:"

        fun decode(pixels: IntArray, width: Int, height: Int): String {
            require(width in 96..4096 && height in 96..4096 && width * height == pixels.size)
            val bitmap = BinaryBitmap(HybridBinarizer(RGBLuminanceSource(width, height, pixels)))
            val reader = QRCodeReader()
            val text = try {
                reader.decode(bitmap).text
            } catch (_: ReaderException) {
                // The detector occasionally mislocates a finder pattern even on a perfect render.
                // Retry clean, square exports without perspective detection. Never skip signed parsing.
                if (width != height || width !in 192..2048) unreadable()
                readSquare(reader, bitmap)
            }
            require(text.startsWith(PREFIX)) { "Not a Wirepost pairing code" }
            return text.substring(PREFIX.length)
        }

        private fun readSquare(reader: QRCodeReader, bitmap: BinaryBitmap): String {
            val pure = mapOf(DecodeHintType.PURE_BARCODE to true)
            repeat(4) { turn ->
                if (turn != 0) bitmap.blackMatrix.rotate90()
                try {
                    return reader.decode(bitmap, pure).text
                } catch (_: ReaderException) {
                    // The clean-image decoder expects the symbol upright.
                }
            }
            unreadable()
        }

        private fun unreadable(): Nothing = throw IllegalArgumentException("No readable Wirepost pairing code")
    }
}

/** Local to the approving primary. Approval times never travel with the signed roster. */
class LinkedDeviceInfo internal constructor(
    val deviceCode: String,
    val approvedAtMillis: Long,
    val historyAllowed: Boolean,
)

internal fun ByteArray.displayCode(): String =
    joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }.uppercase().chunked(4).joinToString(" ")

/** Fixed-size monochrome pixels for the emulator bridge only. No relay or image files. */
@OptIn(WsspPrototypeV2Only::class)
internal object ReviewQrFrame {
    private const val SIDE = 240
    private const val LENGTH = SIDE * SIDE / 8

    fun pack(qr: PairingQr): String {
        val pixels = qr.render(SIDE)
        return ByteArray(LENGTH) { i ->
            var bits = 0
            repeat(8) { bit -> if (pixels[8 * i + bit] != -1) bits = bits or (1 shl bit) }
            bits.toByte()
        }.code()
    }

    fun scan(device: PrivateMessenger, encoded: String): PairingQr {
        val bits = encoded.raw(LENGTH)
        val pixels = IntArray(SIDE * SIDE) { i ->
            if (bits[i / 8].toInt() and (1 shl (i % 8)) == 0) -1 else 0xff000000.toInt()
        }
        return device.scanPairingQr(pixels, SIDE, SIDE)
    }
}
