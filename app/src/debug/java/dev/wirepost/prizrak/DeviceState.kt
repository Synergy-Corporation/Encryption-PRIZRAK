package dev.wirepost.prizrak

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

internal class PendingSend(
    val bytes: ByteArray, val item: PrivateMessage?, val historyTarget: String?,
    val earlierDigests: List<ByteArray> = emptyList(),
) {
    val id = bytes.copyOfRange(5, 21).code()
    val destination = item?.to ?: checkNotNull(historyTarget)
    fun matches(receipt: ByteArray) = receipt.contentEquals(digest(bytes)) || earlierDigests.any { it.contentEquals(receipt) }
}

internal class DeferredCopy(val sender: String, val key: String, val delivery: ByteArray, val receivedAt: Long)
enum class DeliveryIssue { UNAPPROVED, REMOVED, INVALID_CONTENT, HISTORY_CONFLICT }
internal class RejectedCopy(val digest: ByteArray, val reason: DeliveryIssue)

/** All restart-sensitive endpoint state. Transport session secrets and invitation challenges never enter it. */
internal class DeviceState(
    val keys: DeviceKeys,
    val authority: LocalSigner?,
    var enrolment: ByteArray? = null,
) {
    val profile get() = keys.profile
    var account: String? = authority?.accountCode
    val history = PrivateHistory()
    val known = mutableMapOf<String, DeviceRoster>()
    val revoked: Boolean get() = account?.let { root ->
        known[root]?.members?.none { it.route == keys.route }
    } == true
    // Local contact references are hashed and never shared with the relay.
    val contactPins = mutableMapOf<String, String>()
    val sharedContacts = mutableSetOf<String>()
    val contacts get() = if (authority == null) sharedContacts else contactPins.values.toSet()
    var contactVersion = if (authority != null) 1L else 0L
    var publishingContacts = authority != null
    val approvedAt = mutableMapOf<String, Long>()
    val approvedHistory = mutableMapOf<String, List<PrivateMessage>>()
    var pendingLink: LinkIntent? = null
    var historyAllowed = false
    var imported = false
    var publishingList = false
    var pendingAddition: String? = null
    var refreshKeysAt = 0L
    val deferred = mutableListOf<DeferredCopy>()
    val rejected = mutableListOf<RejectedCopy>()
    var lastReceipt: ByteArray? = null
    var unpublished: ByteArray? = null
    val outbox = linkedMapOf<String, PendingSend>()
    val reservedBytes get() = outbox.values.sumOf { it.item?.storedBytes ?: 0 }

    fun retire() {
        keys.retireIdentity()
        enrolment?.fill(0)
        enrolment = null
        unpublished = null
        outbox.clear()
        deferred.clear()
        historyAllowed = false
    }

    fun discard() {
        retire()
        authority?.discard()
        history.clear()
        known.clear()
        contactPins.clear()
        sharedContacts.clear()
        rejected.clear()
        approvedAt.clear()
        approvedHistory.clear()
    }

    fun encode(): ByteArray {
        check(contactPins.size <= MAX_CONTACTS && contacts.size <= MAX_CONTACTS && known.size <= MAX_CONTACTS + 1 &&
            history.size <= PrivateHistory.MAX_RECORDS && deferred.size <= MAX_DEFERRED && rejected.size <= MAX_REJECTED &&
            outbox.size <= MAX_PENDING) {
            "Device vault capacity reached"
        }
        val buffer = WipingBuffer()
        try {
            val out = DataOutputStream(buffer)
            out.writeInt(FORMAT)
            out.writeByte(profile.version)
            out.write(keys.route.raw(16))
            out.writeBoolean(revoked)
            out.optional(enrolment)
            if (!revoked) keys.signer.save(out)
            out.writeBoolean(authority != null)
            authority?.save(out)
            keys.saveUnused(out)
            out.optional(account?.raw(32))
            out.writeBoolean(historyAllowed)
            out.writeBoolean(imported)
            out.writeBoolean(publishingList)
            out.writeBoolean(pendingLink != null)
            pendingLink?.let {
                out.write(it.root.raw(32))
                out.writeLong(it.version)
                out.writeBoolean(it.wantsHistory)
            }
            out.writeInt(contactPins.size)
            contactPins.forEach { (ref, root) ->
                out.write(ref.raw(32))
                out.write(root.raw(32))
            }
            out.writeInt(known.size)
            known.values.forEach { out.blob(it.signedBytes()) }
            out.messages(history.messages())
            out.writeInt(approvedAt.size)
            approvedAt.forEach { (device, time) ->
                out.write(device.raw(16))
                out.writeLong(time)
            }
            out.writeInt(approvedHistory.size)
            approvedHistory.forEach { (device, items) ->
                out.write(device.raw(16))
                out.messages(items)
            }
            out.optional(lastReceipt)
            out.optional(unpublished)
            out.writeByte(outbox.size)
            outbox.values.forEach {
                out.writeByte(it.earlierDigests.size)
                it.earlierDigests.forEach(out::write)
                out.blob(it.bytes)
                it.item?.let(out::message) ?: out.write(checkNotNull(it.historyTarget).raw(16))
            }
            out.writeLong(keys.lastSerial)
            out.writeLong(refreshKeysAt)
            out.optional(pendingAddition?.raw(16))
            out.writeLong(contactVersion)
            out.writeBoolean(publishingContacts)
            out.writeInt(sharedContacts.size)
            sharedContacts.forEach { out.write(it.raw(32)) }
            out.writeInt(history.retention ?: 0)
            out.writeInt(deferred.size)
            deferred.forEach {
                out.write(it.sender.raw(32))
                out.write(it.key.raw(profile.referenceBytes))
                out.blob(it.delivery)
                out.writeLong(it.receivedAt)
            }
            out.writeInt(rejected.size)
            rejected.forEach { out.write(it.digest); out.writeByte(it.reason.ordinal) }
            check(buffer.size() <= DeviceVault.MAX_STATE_BYTES)
            return buffer.toByteArray()
        } finally { buffer.wipe() }
    }

    companion object {
        private const val FORMAT = 4
        // Each pending item can contain a complete nine-copy batch. Keep the vault within its byte budget.
        const val MAX_PENDING = 8
        const val MAX_REPLACEMENTS = 4
        const val MAX_CONTACTS = 1024
        const val MAX_DEFERRED = DeviceKeys.CAPACITY / 2
        const val MAX_REJECTED = 32

        fun decode(bytes: ByteArray): DeviceState {
            val input = DataInputStream(ByteArrayInputStream(bytes))
            val format = input.readInt()
            require(format in 2..FORMAT) { "Unsupported vault format" }
            val legacy = format == 2
            val version = input.readUnsignedByte()
            val profile = MessageProfile.entries.single { it.version == version }
            val route = input.fixed(16).code()
            val retired = !legacy && input.flag()
            val enrolment = input.optional(144)
            if (enrolment != null) require(enrolment.size == 144 && enrolment.copyOfRange(32, 48).code() == route)
            val keys = DeviceKeys(route, profile, if (retired) null else LocalSigner.load(input, profile))
            val authority = if (input.flag()) LocalSigner.load(input, profile) else null
            keys.loadUnused(input)
            val state = DeviceState(keys, authority, enrolment)
            with(state) {
                account = input.optional(32)?.also { require(it.size == 32) }?.code()
                historyAllowed = input.flag()
                imported = input.flag()
                publishingList = input.flag()
                if (input.flag()) {
                    pendingLink = LinkIntent(input.fixed(32).code(), input.readLong().also { require(it > 0) }, input.flag())
                }
                repeat(input.count(MAX_CONTACTS)) {
                    require(contactPins.put(input.fixed(32).code(), input.fixed(32).code()) == null)
                }
                repeat(input.count(MAX_CONTACTS + 1)) {
                    val signed = input.blob(profile.listBytes(5))
                    require(signed.size >= profile.listBytes(1))
                    val root = signed.copyOfRange(4, 36).code()
                    val list = DeviceRoster.signedSnapshot(signed, root, profile)
                    require(known.put(root, list) == null)
                }
                val items = input.messages(if (legacy) 8192 else PrivateHistory.MAX_RECORDS, legacy)
                history.merge(items)
                require(items.size == history.size)
                repeat(input.count(4)) {
                    val target = input.fixed(16).code()
                    val time = input.readLong()
                    require(time > 0 && approvedAt.put(target, time) == null)
                }
                if (authority == null) require(approvedAt.isEmpty())
                else require(approvedAt.keys == known.getValue(authority.accountCode).members.drop(1).map { it.route }.toSet())
                repeat(input.count(4)) {
                    val target = input.fixed(16).code()
                    require(authority != null && known.getValue(authority.accountCode).member(target).history)
                    require(approvedHistory.put(target, input.messages(16, legacy)) == null)
                }
                lastReceipt = input.optional(32)?.also { require(it.size == 32) }
                unpublished = input.optional(1 + profile.uploadLimit * profile.offerBytes)
                // The previous single-send flag is also a valid count of zero or one.
                val pendingCount = input.readUnsignedByte()
                require(pendingCount <= if (format < 4) 1 else MAX_PENDING)
                repeat(pendingCount) {
                    val earlier = if (format < 4) emptyList() else {
                        val count = input.readUnsignedByte().also { require(it <= MAX_REPLACEMENTS) }
                        List(count) { input.fixed(32) }
                    }
                    val batch = input.blob(65_451)
                    require(batch.size > BatchHeader.SIZE)
                    val head = BatchHeader.parse(batch.copyOf(BatchHeader.SIZE), profile)
                    require(head.source == route && head.from == account)
                    val pending = if (head.history) {
                        val target = input.fixed(16).code()
                        require(target in approvedHistory)
                        PendingSend(batch, null, target, earlier)
                    } else {
                        val message = input.message(legacy)
                        require(!message.imported && message.id == head.id && message.from == head.from &&
                            message.to == head.to && message.source == route)
                        PendingSend(batch, message, null, earlier)
                    }
                    require(outbox.values.none { it.destination == pending.destination })
                    require(outbox.put(pending.id, pending) == null)
                }
                history.checkSpace(reservedBytes)
                if (legacy) {
                    // Preserve old queued keys until sync has drained their mailbox.
                    // Legacy uploads cannot be newly published under numbered offers.
                    if (authority == null) sharedContacts.addAll(contactPins.values)
                    if (revoked) retire()
                } else {
                    keys.lastSerial = input.readLong().also { require(it >= 0) }
                    refreshKeysAt = input.readLong().also { require(it >= 0) }
                    pendingAddition = input.optional(16)?.also { require(it.size == 16) }?.code()
                    require(pendingAddition == null || (publishingList && pendingAddition in approvedAt))
                    contactVersion = input.readLong().also { require(it >= 0) }
                    publishingContacts = input.flag()
                    require(!publishingContacts || authority != null)
                    repeat(input.count(MAX_CONTACTS)) { require(sharedContacts.add(input.fixed(32).code())) }
                    require(authority == null || sharedContacts.isEmpty())
                    val limit = input.count(8192)
                    if (limit > 0) {
                        require(history.size <= limit)
                        history.setLimit(limit)
                    }
                    repeat(input.count(MAX_DEFERRED)) {
                        val sender = input.fixed(32).code()
                        val key = input.fixed(profile.referenceBytes).code()
                        val delivery = input.blob(24 * 1024)
                        val receivedAt = input.readLong()
                        require(receivedAt > 0 && deferred.none { it.key == key })
                        deferred.add(DeferredCopy(sender, key, delivery, receivedAt))
                    }
                    repeat(input.count(MAX_REJECTED)) {
                        val hash = input.fixed(32)
                        val reason = DeliveryIssue.entries[input.readUnsignedByte()]
                        rejected.add(RejectedCopy(hash, reason))
                    }
                    require(retired == revoked)
                }
                val root = account
                val approved = contacts
                require(known.keys.all { it == root || it in approved })
                require(keys.remaining - deferred.size in 0..DeviceKeys.CAPACITY && deferred.all { keys.contains(it.key) })
                require(!publishingList || authority != null)
                require(!imported || historyAllowed || revoked)
                if (root == null) {
                    require(authority == null && known.isEmpty() && contacts.isEmpty() && history.size == 0)
                    require(keys.remaining == 0 && unpublished == null && !historyAllowed)
                } else {
                    require(root !in contacts && pendingLink == null)
                    val own = known.getValue(root)
                    if (revoked) {
                        require(authority == null && keys.remaining == 0 && unpublished == null &&
                            state.enrolment == null && deferred.isEmpty() && outbox.isEmpty())
                    } else {
                        val card = own.member(route)
                        require(card.signing == keys.signer.publicCode && card.history == historyAllowed)
                        require((authority != null) == (own.members.first() == card))
                    }
                    if (authority != null) require(authority.accountCode == root)
                    require(items.all { it.from == root || it.to == root })
                }
            }
            require(input.available() == 0)
            return state
        }
    }
}

private class WipingBuffer : ByteArrayOutputStream() {
    fun wipe() = buf.fill(0)
}

private fun DataOutputStream.blob(bytes: ByteArray) {
    writeInt(bytes.size)
    write(bytes)
}

private fun DataOutputStream.optional(bytes: ByteArray?) {
    writeBoolean(bytes != null)
    if (bytes != null) blob(bytes)
}

private fun DataOutputStream.message(item: PrivateMessage) {
    writeBoolean(item.imported)
    writeLong(item.receivedAt ?: 0)
    val encoded = item.encode()
    try { blob(encoded) } finally { encoded.fill(0) }
}

private fun DataOutputStream.messages(items: List<PrivateMessage>) {
    writeInt(items.size)
    items.forEach { message(it) }
}

private fun DataInputStream.fixed(n: Int) = ByteArray(n).also { readFully(it) }
private fun DataInputStream.count(max: Int) = readInt().also { require(it in 0..max) }
private fun DataInputStream.blob(max: Int) = fixed(count(max))
private fun DataInputStream.flag() = readUnsignedByte().also { require(it in 0..1) } == 1
private fun DataInputStream.optional(max: Int) = if (flag()) blob(max) else null
private fun DataInputStream.messages(max: Int, legacy: Boolean) = List(count(max)) { message(legacy) }

private fun DataInputStream.message(legacy: Boolean): PrivateMessage {
    val imported = flag()
    val received = if (legacy) 0L else readLong().also { require(it >= 0) }
    val encoded = blob(2154)
    return try {
        val reader = PrivateReader(encoded)
        PrivateMessage.decode(reader, imported).also {
            reader.end()
            if (received > 0) it.receivedAt = received
        }
    } finally { encoded.fill(0) }
}
