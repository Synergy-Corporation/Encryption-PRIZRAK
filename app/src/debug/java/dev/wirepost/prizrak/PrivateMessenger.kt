package dev.wirepost.prizrak

import java.security.SecureRandom

/** The only interface the messaging layer gives the relay. No private-key or plaintext parameters. */
internal class PrivateChannel(val route: String, val exchange: (ByteArray) -> ByteArray) {
    companion object {
        @OptIn(WsspPrototypeV2Only::class)
        fun via(client: WsspReviewClient) = PrivateChannel(client.route().code(), client::privateFrame)
    }
}

/** Single-user, memory-only prototype. Construct a separate instance on each device. */
@WsspPrototypeV2Only
class PrivateMessenger internal constructor(
    private var channel: PrivateChannel,
    primary: Boolean,
    private val now: () -> Long = System::currentTimeMillis,
) : AutoCloseable {
    private val route = channel.route
    private var localKeys: DeviceKeys? = DeviceKeys(route)
    private val keys get() = checkNotNull(localKeys) { "Device closed" }
    private var authority = if (primary) LocalSigner() else null
    private var pairing = DeviceApproval(authority, now)
    private val history = PrivateHistory()
    private val known = mutableMapOf<String, DeviceRoster>()
    private val contacts = mutableSetOf<String>()
    private val approvedHistory = mutableMapOf<String, List<PrivateMessage>>()
    private var imported = false
    private var lastReceipt: ByteArray? = null
    private var unpublished: ByteArray? = null
    private var unconfirmed: Pending? = null
    private var account: String? = null
    private val random = SecureRandom()

    private class Pending(val id: String, val bytes: ByteArray, val item: PrivateMessage?, val historyTarget: String?)
    private class RelayRejected : IllegalStateException("Private relay rejected the request")

    val deviceCode get() = route
    val accountCode get() = checkNotNull(account) { "Complete device approval first" }
    val syncEnabled get() = known[accountCode]!!.members.size > 1
    val linkedDevices get() = known[accountCode]!!.members.drop(1).map { it.route }
    val hasUnconfirmedSend get() = unconfirmed != null

    init {
        if (primary) {
            account = authority!!.publicCode
            publishRoster(listOf(DeviceCard(route, keys.signer.publicCode)))
            refill()
        }
    }

    companion object {
        fun primary(client: WsspReviewClient) = PrivateMessenger(PrivateChannel.via(client), true)
        fun companionDevice(client: WsspReviewClient) = PrivateMessenger(PrivateChannel.via(client), false)
    }

    /** The code must come from the contact, independently of the relay. */
    @Synchronized
    fun trustContact(verifiedAccountCode: String) {
        require(verifiedAccountCode != accountCode)
        verifiedAccountCode.raw(32)
        contacts += verifiedAccountCode
    }

    @Synchronized
    fun messages(): List<PrivateMessage> = history.messages()

    @Synchronized
    fun reconnect(client: WsspReviewClient) {
        check(localKeys != null && client.route().code() == route)
        channel = PrivateChannel.via(client)
    }

    @Synchronized
    fun createLinkInvitation(): String {
        val roster = known.getValue(accountCode)
        check(roster.members.size < 5)
        return pairing.invite(roster)
    }

    @Synchronized
    fun requestLink(scannedInvitation: String, requestHistory: Boolean = false): LinkRequest {
        check(account == null)
        return pairing.request(scannedInvitation, keys, requestHistory)
    }

    @Synchronized
    fun cancelLink() = pairing.cancel()

    /** Compare on the physical companion screen. Never take both codes from the relay. */
    @Synchronized
    fun approveLink(response: String, comparisonFromCompanion: String, shareHistory: Boolean = false): String {
        val current = known.getValue(accountCode)
        val added = pairing.approve(current, response, comparisonFromCompanion, shareHistory)
        publishRoster(current.members + added)
        if (shareHistory) approvedHistory[added.route] = history.recent()
        return added.route
    }

    @Synchronized
    fun finishLink() {
        check(account == null)
        val root = pairing.requestedRoot()
        val roster = lookup(root).roster
        pairing.validateApproval(roster, keys)
        account = root
        refill()
    }

    @Synchronized
    fun unlink(device: String) {
        val roster = known.getValue(accountCode)
        require(device != route && device in linkedDevices)
        publishRoster(roster.members.filterNot { it.route == device })
        approvedHistory.remove(device)
    }

    @Synchronized
    fun disableSync() {
        publishRoster(known.getValue(accountCode).members.take(1))
        approvedHistory.clear()
    }

    @Synchronized
    fun renewDeviceList() = publishRoster(known.getValue(accountCode).members)

    private fun publishRoster(devices: List<DeviceCard>) {
        val owner = checkNotNull(authority) { "Primary device required" }
        val version = (known[accountCode]?.version ?: 0) + 1
        val next = DeviceRoster(accountCode, version, now() + DeviceRoster.DAY, devices)
        val signed = owner.signed(next.body())
        require(request(1, signed).isEmpty())
        known[accountCode] = next
        pairing.cancel()
    }

    private fun lookup(root: String): Directory {
        val directory = Directory.parse(request(2, root.raw(32)), root, now())
        val newer = directory.roster
        known[root]?.let { previous ->
            require(newer.version >= previous.version && newer.members.first() == previous.members.first()) {
                "Stale device list"
            }
            if (previous.version == newer.version) require(previous.body().contentEquals(newer.body()))
        }
        if (root == account) require(newer.member(route).signing == keys.signer.publicCode)
        known[root] = newer
        return directory
    }

    private fun refill() {
        if (keys.remaining > DeviceKeys.CAPACITY / 2 && unpublished == null) return
        val offers = unpublished ?: keys.newOffers(accountCode).also { unpublished = it }
        require(request(3, offers).isEmpty())
        unpublished = null
    }

    @Synchronized
    fun send(contact: String, text: String): String {
        check(contact in contacts) { "Verify the contact's account code before sending" }
        val message = PrivateMessage(newId(), accountCode, contact, route, now(), text)
        return submit(contact, message, null, listOf(message))
    }

    /** Only the exact pre-link snapshot can be sent, once, to its explicitly approved companion. */
    @Synchronized
    fun transferApprovedHistory(device: String): Int {
        val snapshot = checkNotNull(approvedHistory[device]) { "No history transfer approved" }
        if (snapshot.isEmpty()) {
            approvedHistory.remove(device)
            return 0
        }
        submit(accountCode, null, device, snapshot)
        return snapshot.size
    }

    private fun submit(
        peer: String, item: PrivateMessage?, historyTarget: String?, records: List<PrivateMessage>,
    ): String {
        check(unconfirmed == null) { "Resolve the unconfirmed send first" }
        val plaintext = PrivateHistory.encode(records)
        try {
            val mine = lookup(accountCode)
            val other = if (peer == accountCode) mine else lookup(peer)
            val header = BatchHeader(
                historyTarget != null, item?.id ?: newId(), accountCode, route, mine.roster.version, peer, other.roster.version,
            )
            val targets = if (historyTarget != null) {
                check(authority != null && mine.roster.member(historyTarget).history)
                listOf(historyTarget)
            } else {
                (mine.roster.members + other.roster.members).map { it.route }.filter { it != route }
            }
            require(targets.distinct().size == targets.size && targets.size in 1..9)
            var batch = header.bytes() + targets.size.toByte()
            for (target in targets) {
                val offer = mine.offers[target] ?: other.offers[target] ?: error("Waiting for fresh recipient keys")
                batch += sized(keys.seal(header, target, offer, plaintext))
            }
            unconfirmed = Pending(header.id, batch, item, historyTarget)
            return retryPending()
        } finally {
            plaintext.fill(0)
        }
    }

    /** A lost reply can only retry the identical sealed bytes, including the original batch ID. */
    @Synchronized
    fun retryPending(): String {
        val pending = checkNotNull(unconfirmed)
        val result = try {
            request(4, pending.bytes)
        } catch (rejection: RelayRejected) {
            unconfirmed = null
            throw rejection
        }
        require(result.code() == pending.id)
        pending.item?.let { history.merge(listOf(it)) }
        pending.historyTarget?.let { approvedHistory.remove(it) }
        unconfirmed = null
        return pending.id
    }

    /** Fetch queued ciphertext. Commit to the local view only after every check succeeds. */
    @Synchronized
    fun sync(): Int {
        val before = history.size
        val mine = lookup(accountCode).roster
        for (index in 0 until 128) {
            val packet = request(5)
            if (packet.isEmpty()) break
            val receipt = digest(packet)
            if (lastReceipt?.contentEquals(receipt) != true) {
                accept(packet, mine)
                lastReceipt = receipt
            }
            require(request(6, receipt).isEmpty())
        }
        refill()
        return history.size - before
    }

    private fun accept(delivery: ByteArray, mine: DeviceRoster) {
        val r = PrivateReader(delivery)
        val snapshot = r.sized()
        val packet = r.rest()
        require(packet.size in (BatchHeader.SIZE + 416)..(BatchHeader.SIZE + 160 + 36_864))
        val head = BatchHeader.parse(packet.copyOf(BatchHeader.SIZE))
        require(head.source != route)
        val sender = when {
            head.history -> {
                check(head.from == accountCode && mine.member(route).history && pairing.wantsHistory && !imported)
                require(head.source == mine.members.first().route && head.fromVersion == head.toVersion)
                mine
            }
            head.from == accountCode -> {
                require(head.to in contacts)
                mine
            }
            else -> {
                require(head.to == accountCode && head.from in contacts)
                lookup(head.from).roster
            }
        }
        require(sender.version >= head.fromVersion)
        if (head.to == accountCode) require(mine.version >= head.toVersion)
        val original = DeviceRoster.signedSnapshot(snapshot, head.from)
        require(original.version == head.fromVersion)
        val source = original.member(head.source)
        val (key, plaintext) = keys.open(packet, source)
        try {
            if (source !in sender.members) {
                // No text is accepted from a revoked sender. Authenticate the old
                // copy before retiring its key so the next packet can be processed.
                require(original.version < sender.version)
                keys.consume(key)
                return
            }
            val decoded = PrivateHistory.decode(plaintext, head)
            history.merge(decoded)
            keys.consume(key)
            if (head.history) imported = true
        } finally {
            plaintext.fill(0)
        }
    }

    private fun request(operation: Int, body: ByteArray = ByteArray(0)): ByteArray {
        check(localKeys != null)
        val response = channel.exchange("PZP1".toByteArray() + operation.toByte() + body)
        require(response.size in 1..65_456)
        if (response[0].toInt() != 0) throw RelayRejected()
        return response.copyOfRange(1, response.size)
    }

    private fun newId() = ByteArray(16).also(random::nextBytes).code()

    @Synchronized
    override fun close() {
        localKeys?.discard()
        localKeys = null
        authority = null
        pairing = DeviceApproval(null, now)
        unconfirmed = null
        unpublished = null
        lastReceipt = null
        contacts.clear()
        known.clear()
        approvedHistory.clear()
        history.clear()
        account = null
    }
}
