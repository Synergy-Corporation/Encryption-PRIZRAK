package dev.wirepost.prizrak

import java.io.ByteArrayOutputStream

/** Text and timestamps exist only on the endpoints. Imported records are attested by the primary. */
@ConsistentCopyVisibility
data class PrivateMessage internal constructor(
    val id: String, val from: String, val to: String, val source: String,
    val created: Long, val text: String, val imported: Boolean = false,
) {
    /** Local metadata only. Older vaults have no trustworthy receive time. */
    var receivedAt: Long? = null
        internal set
    val timestampSkewed get() = receivedAt?.let { created - it !in -DeviceRoster.DAY..DeviceRoster.DAY } == true
    internal val storedBytes get() = 119 + text.toByteArray().size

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

class HistoryFullException : IllegalStateException("History full. Free space or set a retention limit, then retry.")

internal class PrivateHistory {
    private val records = linkedMapOf<String, PrivateMessage>()
    private var bytes = 0
    var retention: Int? = null
        private set
    val size get() = records.size
    // LinkedHashMap preserves local arrival order even with a coarse or adjusted
    // clock. The one approved pre-link import precedes all live deliveries.
    fun messages(): List<PrivateMessage> = records.values.toList()
    // Format 2 saved records in sender-timestamp order and had no receipt
    // time. Keep them readable, but do not use that order for new transfers.
    fun recent() = records.values.filter { it.receivedAt != null }.takeLast(16)
    fun clear() { records.clear(); bytes = 0 }

    fun remove(from: String, id: String): Boolean {
        val removed = records.remove("$from:$id") ?: return false
        bytes -= removed.storedBytes
        return true
    }

    fun setLimit(limit: Int?) {
        require(limit == null || limit in 1..8192)
        retention = limit
        trim()
    }

    private fun trim() {
        val limit = retention ?: return
        val iterator = records.values.iterator()
        while (size > limit) {
            bytes -= iterator.next().storedBytes
            iterator.remove()
        }
    }

    fun checkSpace(extra: Int) {
        if (retention == null && bytes + extra > MAX_BYTES) throw HistoryFullException()
    }

    class MergeResult(val added: Int, val conflict: Boolean)

    fun merge(received: List<PrivateMessage>, reserved: Int = 0, importing: Boolean = false): MergeResult {
        val additions = linkedMapOf<String, PrivateMessage>()
        var conflict = false
        for (item in received) {
            val key = item.from + ":" + item.id
            val existing = records[key] ?: additions[key]
            if (existing == null) additions[key] = item
            else if (existing.copy(imported = false) != item.copy(imported = false)) {
                // An authenticated pre-link snapshot cannot overwrite a live record. Keep its other entries.
                require(importing && item.imported && key in records) { "Message ID conflict" }
                conflict = true
            }
        }
        val extra = additions.values.sumOf { it.storedBytes }
        checkSpace(extra + reserved)
        if (additions.isNotEmpty() && additions.values.all { it.imported } && records.isNotEmpty()) {
            val live = records.values.toList()
            records.clear()
            records.putAll(additions)
            live.forEach { records[it.from + ":" + it.id] = it }
        } else {
            records.putAll(additions)
        }
        bytes += extra
        trim()
        return MergeResult(additions.size, conflict)
    }

    companion object {
        // Byte accounting includes the vault's length, import flag and receive time.
        const val MAX_BYTES = 18 * 1024 * 1024
        const val MAX_RECORDS = MAX_BYTES / 120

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
