package dev.wirepost.prizrak

import java.security.SecureRandom

enum class ContactKeyStatus { UNVERIFIED, VERIFIED, CHANGED }

/** The only interface the messaging layer gives the relay. No private-key or plaintext parameters. */
internal class PrivateChannel(val route: String, val exchange: (ByteArray) -> ByteArray) {
    companion object {
        @OptIn(WsspPrototypeV2Only::class)
        fun via(client: WsspReviewClient) = PrivateChannel(client.route().code(), client::privateFrame)
    }
}

/** One endpoint per device. Persisted instances always open with a fresh transport session. */
@WsspPrototypeV2Only
class PrivateMessenger private constructor(
    private var channel: PrivateChannel,
    initial: DeviceState,
    private val vault: DeviceVault?,
    private val now: () -> Long,
) : AutoCloseable {
    internal constructor(
        channel: PrivateChannel, primary: Boolean,
        profile: MessageProfile = MessageProfile.HYBRID,
        now: () -> Long = System::currentTimeMillis,
    ) : this(channel, fresh(channel, primary, profile, null), null, now)

    private val route = channel.route
    private var local: DeviceState? = initial
    private val state get() = checkNotNull(local) { "Device closed" }
    private val keys get() = state.keys
    private var pairing = DeviceApproval(initial.authority, initial.profile, now)
    private val random = SecureRandom()
    private class RelayRejected : IllegalStateException("Private relay rejected the request")

    val deviceCode get() = route
    val profile get() = state.profile
    val accountCode get() = checkNotNull(state.account) { "Complete device approval first" }
    val syncEnabled get() = !state.revoked && state.known.getValue(accountCode).members.size > 1
    val linkedDevices get() = if (state.revoked) emptyList() else state.known.getValue(accountCode).members.drop(1).map { it.route }
    val approvedDevices: List<LinkedDeviceInfo>
        @Synchronized get() {
            check(state.authority != null) { "Only the primary records approval times" }
            return state.known.getValue(accountCode).members.drop(1).map {
                LinkedDeviceInfo(it.route, state.approvedAt.getValue(it.route), it.history)
            }
        }
    val hasUnconfirmedSend get() = state.unconfirmed != null
    val unconfirmedId get() = state.unconfirmed?.id

    init {
        require(initial.keys.route == route)
        if (initial.authority != null && initial.known.isEmpty()) {
            publishRoster(listOf(DeviceCard(route, keys.signer.publicCode)))
            refill()
        }
    }

    companion object {
        fun primary(client: WsspReviewClient, profile: MessageProfile = MessageProfile.HYBRID) =
            PrivateMessenger(PrivateChannel.via(client), true, profile)

        fun companionDevice(client: WsspReviewClient, profile: MessageProfile = MessageProfile.HYBRID) =
            PrivateMessenger(PrivateChannel.via(client), false, profile)

        private fun fresh(channel: PrivateChannel, primary: Boolean, profile: MessageProfile, enrolment: ByteArray?) =
            DeviceState(DeviceKeys(channel.route, profile), if (primary) LocalSigner(profile) else null, enrolment?.copyOf())

        internal fun createStored(
            channel: PrivateChannel, primary: Boolean, profile: MessageProfile, vault: DeviceVault,
            enrolment: ByteArray? = null,
        ): PrivateMessenger = guarded(vault) {
            vault.requireNew()
            if (enrolment != null) require(enrolment.size == 144 && enrolment.copyOfRange(32, 48).code() == channel.route)
            val state = fresh(channel, primary, profile, enrolment)
            try {
                if (!primary) vault.save(state)
                PrivateMessenger(channel, state, vault, System::currentTimeMillis)
            } catch (failure: Throwable) {
                state.discard()
                throw failure
            }
        }

        internal fun restore(
            vault: DeviceVault, expected: MessageProfile, channel: (DeviceState) -> PrivateChannel,
        ): PrivateMessenger = guarded(vault) {
            val state = vault.load()
            try {
                check(state.profile == expected) { "Wrong message profile" }
                PrivateMessenger(channel(state), state, vault, System::currentTimeMillis)
            } catch (failure: Throwable) {
                state.discard()
                throw failure
            }
        }

        private inline fun guarded(vault: DeviceVault, open: () -> PrivateMessenger): PrivateMessenger =
            try { open() } catch (failure: Throwable) {
                vault.close()
                throw failure
            }
    }

    private fun checkpoint() {
        if (vault == null) return
        try {
            vault.save(state)
        } catch (failure: Throwable) {
            // Never acknowledge, retry or continue from memory after an uncertain disk commit.
            close()
            throw failure
        }
    }

    private fun contactReference(localId: String): String {
        require(localId.isNotBlank() && localId.length <= 256)
        return digest(localId.encodeToByteArray(throwOnInvalidSequence = true)).code()
    }

    @Synchronized
    fun contactKeyStatus(localId: String, presentedCode: String): ContactKeyStatus {
        presentedCode.raw(32)
        val pinned = state.contactPins[contactReference(localId)] ?: return ContactKeyStatus.UNVERIFIED
        return if (pinned == presentedCode) ContactKeyStatus.VERIFIED else ContactKeyStatus.CHANGED
    }

    /** Pin an independently verified account code to a stable, local-only contact reference. */
    @Synchronized
    fun trustContact(verifiedAccountCode: String, localId: String = verifiedAccountCode) {
        require(verifiedAccountCode != accountCode)
        when (contactKeyStatus(localId, verifiedAccountCode)) {
            ContactKeyStatus.CHANGED -> error("Contact key changed. Verify the new identity separately.")
            ContactKeyStatus.VERIFIED -> return
            ContactKeyStatus.UNVERIFIED -> {
                state.contactPins[contactReference(localId)] = verifiedAccountCode
                checkpoint()
            }
        }
    }

    /** For address-book sends, check the pinned identity before any network operation. */
    @Synchronized
    fun sendVerified(localId: String, presentedCode: String, text: String): String {
        when (contactKeyStatus(localId, presentedCode)) {
            ContactKeyStatus.CHANGED -> error("Contact key changed. Sending paused.")
            ContactKeyStatus.UNVERIFIED -> error("Verify this contact first")
            ContactKeyStatus.VERIFIED -> return send(presentedCode, text)
        }
    }

    @Synchronized
    fun messages(): List<PrivateMessage> = state.history.messages()

    @Synchronized
    fun reconnect(client: WsspReviewClient) {
        check(local != null && client.route().code() == route)
        channel = PrivateChannel.via(client)
    }

    @Synchronized
    fun createLinkInvitation(): String {
        finishPublication()
        val roster = state.known.getValue(accountCode)
        check(roster.members.size < 5)
        return pairing.invite(roster)
    }

    @Synchronized
    fun createInvitationQr(): PairingQr = pairing.invitationQr(createLinkInvitation())

    fun pairingScan(): PairingScan = PairingScan(this)

    fun scanPairingQr(pixels: IntArray, width: Int, height: Int): PairingQr {
        require(!profile.composite) { "Keep a pairingScan collector for the complete QR sequence" }
        return verifyPairing(PairingQr.decode(pixels, width, height))
    }

    /** Verify the signature and role before displaying any request for human approval. */
    @Synchronized
    internal fun verifyPairing(content: String): PairingQr {
        if (state.account == null) return pairing.invitationQr(content)
        check(state.authority != null) { "Only the primary may approve a device" }
        pairing.inspect(state.known.getValue(accountCode), content)
        return pairing.responseQr(content)
    }

    @Synchronized
    fun replyToInvitation(scan: PairingQr, codeOnPrimary: String, requestHistory: Boolean = false): PairingQr {
        require(scan.invitation && scan.displayCode == codeOnPrimary) { "Primary comparison failed" }
        return pairing.responseQr(requestLink(scan.payload, requestHistory).response)
    }

    @Synchronized
    fun approveScannedDevice(scan: PairingQr, codeOnCompanion: String, shareHistory: Boolean = false): String {
        require(!scan.invitation)
        val compared = if (codeOnCompanion == scan.displayCode) scan.comparison else ""
        return approveLink(scan.payload, compared, shareHistory)
    }

    @Synchronized
    fun requestLink(scannedInvitation: String, requestHistory: Boolean = false): LinkRequest {
        check(state.account == null)
        return pairing.request(scannedInvitation, keys, requestHistory).also {
            state.pendingLink = pairing.requested
            checkpoint()
        }
    }

    @Synchronized
    fun cancelLink() {
        pairing.cancel()
        if (state.pendingLink != null) {
            state.pendingLink = null
            checkpoint()
        }
    }

    /** Compare on the physical companion screen. Never take both codes from the relay. */
    @Synchronized
    fun approveLink(response: String, comparisonFromCompanion: String, shareHistory: Boolean = false): String {
        finishPublication()
        val current = state.known.getValue(accountCode)
        val added = pairing.approve(current, response, comparisonFromCompanion, shareHistory)
        state.approvedAt[added.route] = now()
        if (shareHistory) state.approvedHistory[added.route] = state.history.recent()
        publishRoster(current.members + added)
        return added.route
    }

    @Synchronized
    fun finishLink() {
        check(state.account == null)
        val intent = checkNotNull(state.pendingLink)
        val roster = Directory.parse(request(2, intent.root.raw(32)), intent.root, now(), profile).roster
        intent.validate(roster, keys)
        state.account = intent.root
        state.historyAllowed = roster.member(route).history
        state.known[intent.root] = roster
        state.pendingLink = null
        checkpoint()
        refill()
    }

    @Synchronized
    fun unlink(device: String) {
        val roster = state.known.getValue(accountCode)
        require(device != route && device in linkedDevices)
        publishRoster(roster.members.filterNot { it.route == device })
    }

    @Synchronized
    fun disableSync() = publishRoster(state.known.getValue(accountCode).members.take(1))

    @Synchronized
    fun renewDeviceList() = publishRoster(state.known.getValue(accountCode).members)

    private fun publishRoster(devices: List<DeviceCard>) {
        val owner = checkNotNull(state.authority) { "Primary device required" }
        finishPublication()
        val version = (state.known[accountCode]?.version ?: 0) + 1
        val next = DeviceRoster(accountCode, version, now() + DeviceRoster.DAY, devices, profile,
            authority = if (profile.composite) owner.publicCode.raw(profile.signingBytes) else ByteArray(0))
        state.known[accountCode] = DeviceRoster.signedSnapshot(owner.signed(next.body()), accountCode, profile)
        val retained = devices.map { it.route }.toSet()
        state.approvedHistory.keys.retainAll(retained)
        state.approvedAt.keys.retainAll(retained)
        state.unconfirmed?.historyTarget?.let { if (it !in state.approvedHistory) state.unconfirmed = null }
        pairing.cancel()
        state.publishingList = true
        checkpoint()
        finishPublication()
    }

    // The relay accepts repetition of this exact signed list after a lost reply.
    private fun finishPublication() {
        if (!state.publishingList) return
        require(request(1, state.known.getValue(accountCode).signedBytes()).isEmpty())
        state.publishingList = false
        checkpoint()
    }

    private fun lookup(root: String): Directory {
        finishPublication()
        val directory = Directory.parse(request(2, root.raw(32)), root, now(), profile)
        val newer = directory.roster
        val previous = state.known[root]
        if (previous != null) {
            require(newer.version >= previous.version && newer.members.first() == previous.members.first()) {
                "Stale device list"
            }
            if (previous.version == newer.version) require(previous.body().contentEquals(newer.body()))
        }
        if (previous?.version != newer.version) {
            state.known[root] = newer
            if (state.revoked) {
                keys.discard()
                state.unpublished = null
            }
            checkpoint()
        }
        if (root == state.account) require(newer.member(route).signing == keys.signer.publicCode)
        return directory
    }

    private fun refill() {
        if (keys.remaining > DeviceKeys.CAPACITY / 2 && state.unpublished == null) return
        do {
            val retry = state.unpublished
            val offers = retry ?: keys.newOffers(accountCode).also {
                state.unpublished = it
                checkpoint() // Keep each seed before giving out its public half.
            }
            if (retry == null || !request(7).contentEquals(digest(offers))) {
                require(request(3, offers).isEmpty())
            }
            state.unpublished = null
        } while (keys.remaining < DeviceKeys.CAPACITY)
        checkpoint()
    }

    @Synchronized
    fun send(contact: String, text: String): String {
        check(contact in state.contacts) { "Verify the contact's account code before sending" }
        val message = PrivateMessage(newId(), accountCode, contact, route, now(), text)
        return submit(contact, message, null, listOf(message))
    }

    /** Only the exact pre-link snapshot can be sent, once, to its explicitly approved companion. */
    @Synchronized
    fun transferApprovedHistory(device: String): Int {
        val snapshot = checkNotNull(state.approvedHistory[device]) { "No history transfer approved" }
        if (snapshot.isEmpty()) {
            state.approvedHistory.remove(device)
            checkpoint()
            return 0
        }
        submit(accountCode, null, device, snapshot)
        return snapshot.size
    }

    private fun submit(
        peer: String, item: PrivateMessage?, historyTarget: String?, records: List<PrivateMessage>,
    ): String {
        check(state.unconfirmed == null) { "Resolve the unconfirmed send first" }
        val plaintext = PrivateHistory.encode(records)
        try {
            val mine = lookup(accountCode)
            val other = if (peer == accountCode) mine else lookup(peer)
            val header = BatchHeader(
                historyTarget != null, item?.id ?: newId(), accountCode, route, mine.roster.version, peer, other.roster.version, profile,
            )
            val targets = if (historyTarget != null) {
                check(state.authority != null && mine.roster.member(historyTarget).history)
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
            val pending = PendingSend(batch, item, historyTarget)
            state.unconfirmed = pending
            checkpoint()
            return submitPending(pending)
        } finally {
            plaintext.fill(0)
        }
    }

    /** An old batch may include a removed device. Never send those copies to the relay again. */
    @Synchronized
    fun retryPending(): String {
        val pending = checkNotNull(state.unconfirmed)
        val head = BatchHeader.parse(pending.bytes.copyOf(BatchHeader.SIZE), profile)
        val own = lookup(accountCode).roster
        val peer = if (head.to == accountCode) own else lookup(head.to).roster
        if (own.version != head.fromVersion || peer.version != head.toVersion) {
            val receipt = request(8, head.id.raw(16))
            check(receipt.contentEquals(digest(pending.bytes))) {
                "Device list changed and delivery is uncertain. No copy was retransmitted."
            }
            return confirm(pending)
        }
        return submitPending(pending)
    }

    /** Explicit local decision. This cannot recall a submission the relay already accepted. */
    @Synchronized
    fun dismissUnconfirmed(id: String) {
        require(state.unconfirmed?.id == id)
        state.unconfirmed = null
        checkpoint()
    }

    private fun submitPending(pending: PendingSend): String {
        val result = try {
            request(4, pending.bytes)
        } catch (rejection: RelayRejected) {
            state.unconfirmed = null
            checkpoint()
            throw rejection
        }
        require(result.code() == pending.id)
        return confirm(pending)
    }

    private fun confirm(pending: PendingSend): String {
        pending.item?.let { state.history.merge(listOf(it)) }
        pending.historyTarget?.let { state.approvedHistory.remove(it) }
        state.unconfirmed = null
        checkpoint()
        return pending.id
    }

    /** Fetch queued ciphertext. Commit to the local view only after every check succeeds. */
    @Synchronized
    fun sync(): Int {
        val before = state.history.size
        val mine = lookup(accountCode).roster
        if (state.unpublished != null) refill()
        for (index in 0 until 128) {
            val packet = request(5)
            if (packet.isEmpty()) break
            val receipt = digest(packet)
            if (state.lastReceipt?.contentEquals(receipt) != true) {
                accept(packet, mine)
                state.lastReceipt = receipt
                checkpoint() // History, consumed key and receipt become durable as one operation.
            }
            require(request(6, receipt).isEmpty())
        }
        refill()
        return state.history.size - before
    }

    private fun accept(delivery: ByteArray, mine: DeviceRoster) {
        val r = PrivateReader(delivery)
        val snapshot = r.sized()
        val packet = r.rest()
        val overhead = BatchHeader.SIZE + profile.copyOverhead
        require(packet.size in (overhead + 256)..(overhead + 36_864))
        val head = BatchHeader.parse(packet.copyOf(BatchHeader.SIZE), profile)
        require(head.source != route)
        val sender = when {
            head.history -> {
                check(head.from == accountCode && mine.member(route).history && state.historyAllowed && !state.imported)
                require(head.source == mine.members.first().route && head.fromVersion == head.toVersion)
                mine
            }
            head.from == accountCode -> {
                require(head.to in state.contacts)
                mine
            }
            else -> {
                require(head.to == accountCode && head.from in state.contacts)
                lookup(head.from).roster
            }
        }
        require(sender.version >= head.fromVersion)
        if (head.to == accountCode) require(mine.version >= head.toVersion)
        val original = DeviceRoster.signedSnapshot(snapshot, head.from, profile)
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
            state.history.merge(decoded)
            keys.consume(key)
            if (head.history) state.imported = true
        } finally {
            plaintext.fill(0)
        }
    }

    private fun request(operation: Int, body: ByteArray = ByteArray(0)): ByteArray {
        check(!state.revoked) { "This device is no longer authorised" }
        val response = channel.exchange("PZP${profile.version}".toByteArray() + operation.toByte() + body)
        require(response.size in 1..65_456)
        if (response[0].toInt() != 0) throw RelayRejected()
        return response.copyOfRange(1, response.size)
    }

    private fun newId() = ByteArray(16).also(random::nextBytes).code()

    @Synchronized
    override fun close() {
        local?.discard()
        local = null
        pairing = DeviceApproval(null, now = now)
        vault?.close()
    }
}
