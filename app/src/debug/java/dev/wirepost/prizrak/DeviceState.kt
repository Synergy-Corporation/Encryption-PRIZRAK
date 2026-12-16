package dev.wirepost.prizrak

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

internal class PendingSend(val bytes: ByteArray, val item: PrivateMessage?, val historyTarget: String?) {
    val id = bytes.copyOfRange(5, 21).code()
}

/** All restart-sensitive endpoint state. Transport session secrets and invitation challenges never enter it. */
internal class DeviceState(
    val keys: DeviceKeys,
    val authority: LocalSigner?,
    val enrolment: ByteArray? = null,
) {
    val profile get() = keys.profile
    var account: String? = authority?.accountCode
    val history = PrivateHistory()
    val known = mutableMapOf<String, DeviceRoster>()
    val revoked: Boolean get() = account?.let { root ->
        known[root]?.members?.none { it.route == keys.route && it.signing == keys.signer.publicCode }
    } == true
    // Local contact references are hashed and never shared with the relay.
    val contactPins = mutableMapOf<String, String>()
    val contacts get() = contactPins.values
    val approvedAt = mutableMapOf<String, Long>()
    val approvedHistory = mutableMapOf<String, List<PrivateMessage>>()
    var pendingLink: LinkIntent? = null
    var historyAllowed = false
    var imported = false
    var publishingList = false
    var lastReceipt: ByteArray? = null
    var unpublished: ByteArray? = null
    var unconfirmed: PendingSend? = null

    fun discard() {
        keys.discard()
        keys.signer.discard()
        authority?.discard()
        enrolment?.fill(0)
        history.clear()
        known.clear()
        contactPins.clear()
        approvedAt.clear()
        approvedHistory.clear()
        unconfirmed = null
    }

    fun encode(): ByteArray {
        check(contacts.size <= MAX_CONTACTS && known.size <= MAX_CONTACTS + 1 && history.size <= MAX_MESSAGES) {
            "Device vault capacity reached"
        }
        val buffer = WipingBuffer()
        try {
            val out = DataOutputStream(buffer)
            out.writeInt(FORMAT)
            out.writeByte(profile.version)
            out.write(keys.route.raw(16))
            out.optional(enrolment)
            keys.signer.save(out)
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
            out.writeBoolean(unconfirmed != null)
            unconfirmed?.let {
                out.blob(it.bytes)
                it.item?.let(out::message) ?: out.write(checkNotNull(it.historyTarget).raw(16))
            }
            check(buffer.size() <= DeviceVault.MAX_STATE_BYTES)
            return buffer.toByteArray()
        } finally { buffer.wipe() }
    }

    companion object {
        private const val FORMAT = 2
        private const val MAX_MESSAGES = 8192
        private const val MAX_CONTACTS = 1024

        fun decode(bytes: ByteArray): DeviceState {
            val input = DataInputStream(ByteArrayInputStream(bytes))
            require(input.readInt() == FORMAT) { "Unsupported vault format" }
            val version = input.readUnsignedByte()
            val profile = MessageProfile.entries.single { it.version == version }
            val route = input.fixed(16).code()
            val enrolment = input.optional(144)
            if (enrolment != null) require(enrolment.size == 144 && enrolment.copyOfRange(32, 48).code() == route)
            val keys = DeviceKeys(route, profile, LocalSigner.load(input, profile))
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
                    require(root == account || root in contacts)
                    val list = DeviceRoster.signedSnapshot(signed, root, profile)
                    require(known.put(root, list) == null)
                }
                val items = input.messages(MAX_MESSAGES)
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
                    require(approvedHistory.put(target, input.messages(16)) == null)
                }
                lastReceipt = input.optional(32)?.also { require(it.size == 32) }
                unpublished = input.optional(1 + profile.uploadLimit * profile.offerBytes)
                if (input.flag()) {
                    val batch = input.blob(65_451)
                    require(batch.size > BatchHeader.SIZE)
                    val head = BatchHeader.parse(batch.copyOf(BatchHeader.SIZE), profile)
                    require(head.source == route && head.from == account)
                    unconfirmed = if (head.history) {
                        val target = input.fixed(16).code()
                        require(target in approvedHistory)
                        PendingSend(batch, null, target)
                    } else {
                        val message = input.message()
                        require(!message.imported && message.id == head.id && message.from == head.from &&
                            message.to == head.to && message.source == route && message.to in contacts)
                        PendingSend(batch, message, null)
                    }
                }
                val root = account
                require(!publishingList || authority != null)
                require(!imported || historyAllowed)
                if (root == null) {
                    require(authority == null && known.isEmpty() && contacts.isEmpty() && history.size == 0)
                    require(keys.remaining == 0 && unpublished == null && !historyAllowed)
                } else {
                    require(root !in contacts && pendingLink == null)
                    val own = known.getValue(root)
                    if (revoked) {
                        require(authority == null && keys.remaining == 0 && unpublished == null)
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
private fun DataInputStream.messages(max: Int) = List(count(max)) { message() }

private fun DataInputStream.message(): PrivateMessage {
    val imported = flag()
    val encoded = blob(2154)
    return try {
        val reader = PrivateReader(encoded)
        PrivateMessage.decode(reader, imported).also { reader.end() }
    } finally { encoded.fill(0) }
}
