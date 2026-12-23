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
    composite: Boolean = false,
) {
    val displayCode: String = comparison.raw(if (composite) 32 else 16).displayCode()

    val frameCount = if (composite) PARTS else 1
    private val packetId = if (composite) digest(payload.toByteArray()).code() else ""

    internal fun part(index: Int): String {
        require(index in 0 until frameCount)
        if (frameCount == 1) return payload
        val start = index * CHUNK
        return "3/$packetId/$index/" + payload.substring(start, minOf(payload.length, start + CHUNK))
    }

    /** Square ARGB pixels. Large signed proofs travel in a bounded sequence of QR images. */
    fun render(side: Int, index: Int = 0): IntArray {
        require(side in 192..2048)
        val matrix = QRCodeWriter().encode(PREFIX + part(index), BarcodeFormat.QR_CODE, side, side,
            mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M))
        return IntArray(side * side) { if (matrix[it % side, it / side]) 0xff000000.toInt() else -1 }
    }

    override fun toString() = "PairingQr(redacted)"

    internal companion object {
        const val PARTS = 8
        const val CHUNK = 920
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

/** Local scan state only. No partial result can authorise a device. Drop the collector to start over. */
@WsspPrototypeV2Only
class PairingScan internal constructor(private val device: PrivateMessenger) {
    val expected = if (device.profile.composite) PairingQr.PARTS else 1
    private val parts = arrayOfNulls<String>(expected)
    private var group: String? = null
    private var finished = false
    var received = 0
        private set

    fun add(pixels: IntArray, width: Int, height: Int): PairingQr? =
        addPart(PairingQr.decode(pixels, width, height))

    @Synchronized
    internal fun addPart(part: String): PairingQr? {
        check(!finished) { "Scan already complete" }
        if (expected == 1) {
            finished = true
            received = 1
            return device.verifyPairing(part)
        }
        require(part.length <= 48 + PairingQr.CHUNK)
        val fields = part.split('/', limit = 4)
        require(fields.size == 4 && fields[0] == "3")
        val id = fields[1]
        id.raw(32)
        require(group == null || group == id) { "Mixed pairing codes" }
        val index = fields[2].singleOrNull()?.minus('0') ?: error("Invalid QR frame")
        require(index in parts.indices)
        val chunk = fields[3]
        require(chunk.length in 1..PairingQr.CHUNK && (index == parts.lastIndex || chunk.length == PairingQr.CHUNK))
        require(chunk.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' })
        group = id
        parts[index]?.let { require(it == chunk); return null }
        parts[index] = chunk
        if (++received < expected) return null
        finished = true
        val payload = parts.joinToString("") { checkNotNull(it) }
        require(digest(payload.toByteArray()).code() == id) { "Pairing sequence mismatch" }
        return device.verifyPairing(payload)
    }
}

enum class DeviceKeyStatus { UNKNOWN, READY, EXPIRING, NEEDS_SYNC }

/** Approval times and observed offer status stay local to the approving primary. */
class LinkedDeviceInfo internal constructor(
    val deviceCode: String,
    val approvedAtMillis: Long,
    val historyAllowed: Boolean,
    val paused: Boolean = false,
    val keyStatus: DeviceKeyStatus = DeviceKeyStatus.UNKNOWN,
)

internal fun ByteArray.displayCode(): String =
    joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }.uppercase().chunked(4).joinToString(" ")

/** Fixed-size monochrome pixels for the emulator bridge only. No relay or image files. */
@OptIn(WsspPrototypeV2Only::class)
internal object ReviewQrFrame {
    private const val SIDE = 256
    private const val LENGTH = SIDE * SIDE / 8

    fun pack(qr: PairingQr): String {
        val packed = ByteArray(qr.frameCount * LENGTH)
        repeat(qr.frameCount) { index ->
            val pixels = qr.render(SIDE, index)
            repeat(LENGTH) { i ->
                var bits = 0
                repeat(8) { bit -> if (pixels[8 * i + bit] != -1) bits = bits or (1 shl bit) }
                packed[index * LENGTH + i] = bits.toByte()
            }
        }
        return packed.code()
    }

    fun scan(device: PrivateMessenger, encoded: String): PairingQr {
        val scan = device.pairingScan()
        val bits = encoded.raw(LENGTH * scan.expected)
        repeat(scan.expected) { index ->
            val pixels = IntArray(SIDE * SIDE) { i ->
                if (bits[index * LENGTH + i / 8].toInt() and (1 shl (i % 8)) == 0) -1 else 0xff000000.toInt()
            }
            scan.add(pixels, SIDE, SIDE)?.let { return it }
        }
        error("Incomplete QR exchange")
    }
}
