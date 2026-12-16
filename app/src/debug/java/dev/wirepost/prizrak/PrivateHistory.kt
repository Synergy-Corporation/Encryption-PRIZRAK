package dev.wirepost.prizrak

import java.io.ByteArrayOutputStream

/** Text and timestamps exist only on the endpoints. Imported records are attested by the primary. */
@ConsistentCopyVisibility
data class PrivateMessage internal constructor(
    val id: String, val from: String, val to: String, val source: String,
    val created: Long, val text: String, val imported: Boolean = false,
) {
    override fun toString() = "PrivateMessage(redacted)"

    internal companion object {
        fun decode(reader: PrivateReader, imported: Boolean): PrivateMessage {
            val id = reader.take(16).code()
            val from = reader.take(32).code()
            val to = reader.take(32).code()
            val source = reader.take(16).code()
            val created = reader.long()
            val text = reader.sized()
            try {
                require(from != to && text.size in 1..2048)
                return PrivateMessage(id, from, to, source, created, text.decodeToString(throwOnInvalidSequence = true), imported)
            } finally { text.fill(0) }
        }
    }

    internal fun encode(): ByteArray {
        require(from != to && created > 0)
        val utf8 = text.encodeToByteArray(throwOnInvalidSequence = true)
        require(utf8.size in 1..2048) { "A test message must contain 1 to 2048 UTF-8 bytes" }
        return id.raw(16) + from.raw(32) + to.raw(32) + source.raw(16) + u64(created) + sized(utf8)
    }
}

internal class PrivateHistory {
    private val records = linkedMapOf<String, PrivateMessage>()
    val size get() = records.size
    fun messages(): List<PrivateMessage> = records.values.sortedWith(compareBy({ it.created }, { it.id }))
    fun recent() = messages().takeLast(16)
    fun clear() = records.clear()

    fun merge(received: List<PrivateMessage>) {
        val additions = linkedMapOf<String, PrivateMessage>()
        for (item in received) {
            val key = item.from + ":" + item.id
            val existing = records[key] ?: additions[key]
            if (existing == null) additions[key] = item
            else require(existing.copy(imported = false) == item.copy(imported = false)) { "Message ID conflict" }
        }
        records.putAll(additions)
    }

    companion object {
        fun encode(items: List<PrivateMessage>): ByteArray {
            require(items.size in 1..16)
            val buffer = ByteArrayOutputStream()
            buffer.write(items.size)
            items.forEach { buffer.write(it.encode()) }
            val data = sized(buffer.toByteArray())
            return data.copyOf((data.size + 255) / 256 * 256)
        }

        fun decode(bytes: ByteArray, header: BatchHeader): List<PrivateMessage> {
            require(bytes.size % 256 == 0 && bytes.size in 256..(if (header.history) 36_864 else 2304))
            val padded = PrivateReader(bytes)
            val body = PrivateReader(padded.sized())
            val padding = padded.rest()
            require(padding.size < 256 && padding.all { it == 0.toByte() })
            val count = body.byte()
            require(if (header.history) count in 1..16 else count == 1)
            val result = List(count) {
                val item = PrivateMessage.decode(body, header.history)
                if (header.history) {
                    require(header.from == item.from || header.from == item.to)
                } else {
                    require(item.id == header.id && item.from == header.from && item.to == header.to && item.source == header.source)
                }
                item
            }
            body.end()
            return result
        }
    }
}
