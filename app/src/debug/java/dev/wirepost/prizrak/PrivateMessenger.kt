package dev.wirepost.prizrak

import java.nio.charset.CharacterCodingException
import java.security.SecureRandom
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.RuntimeCryptoException

enum class ContactKeyStatus { UNVERIFIED, VERIFIED, CHANGED }

/** The only interface the messaging layer gives the relay. No private-key or plaintext parameters. */
internal class PrivateChannel(
    val route: String, val retire: () -> Unit = {}, val exchange: (ByteArray) -> ByteArray,
) {
    companion object {
        @OptIn(WsspPrototypeV2Only::class)
        fun via(client: WsspReviewClient) = PrivateChannel(client.route().code(), client::close, client::privateFrame)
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
    private enum class Rejection(val message: String) {
        INVALID("Private relay rejected the request"),
        EXPIRED("Signed device list or offer expired"),
        ROUTE_UNAVAILABLE("Device route unavailable. Pair with a new transport enrolment."),
        APPROVAL_REQUIRED("Both primary devices must verify each other's account codes"),
        BUSY("Mailbox busy. Sync and retry."),
    }
    private class RelayRejected(val reason: Rejection) : IllegalStateException(reason.message)

    val deviceCode get() = route
    val profile get() = state.profile
    val accountCode get() = checkNotNull(state.account) { "Complete device approval first" }
    val revoked get() = state.revoked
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
    val deferredCount get() = state.deferred.size
    val recentDeliveryIssues get() = state.rejected.map { it.reason }

    init {
        require(initial.keys.route == route)
        if (initial.authority != null && initial.known.isEmpty()) {
            publishRoster(listOf(DeviceCard(route, keys.signer.publicCode)))
            syncContacts()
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
            now: () -> Long = System::currentTimeMillis,
        ): PrivateMessenger = guarded(vault) {
            vault.requireNew()
            if (enrolment != null) require(enrolment.size == 144 && enrolment.copyOfRange(32, 48).code() == channel.route)
            val state = fresh(channel, primary, profile, enrolment)
            try {
                if (!primary) vault.save(state)
                PrivateMessenger(channel, state, vault, now)
            } catch (failure: Throwable) {
                state.discard()
                throw failure
            }
        }

        internal fun restore(
            vault: DeviceVault, expected: MessageProfile,
            now: () -> Long = System::currentTimeMillis, channel: (DeviceState) -> PrivateChannel,
        ): PrivateMessenger = guarded(vault) {
            val state = vault.load()
            try {
                check(state.profile == expected) { "Wrong message profile" }
                PrivateMessenger(channel(state), state, vault, now)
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
        val pinned = state.contactPins[contactReference(localId)]
        if (pinned != null && pinned != presentedCode) return ContactKeyStatus.CHANGED
        return if ((pinned != null || localId == presentedCode) && presentedCode in state.contacts)
            ContactKeyStatus.VERIFIED else ContactKeyStatus.UNVERIFIED
    }

    /** Pin an independently verified account code to a stable, local-only contact reference. */
    @Synchronized
    fun trustContact(verifiedAccountCode: String, localId: String = verifiedAccountCode) {
        check(!state.revoked) { "This device was removed" }
        require(verifiedAccountCode != accountCode)
        when (contactKeyStatus(localId, verifiedAccountCode)) {
            ContactKeyStatus.CHANGED -> error("Contact key changed. Verify the new identity separately.")
            ContactKeyStatus.VERIFIED -> if (state.publishingContacts) publishContacts()
            ContactKeyStatus.UNVERIFIED -> {
                val added = verifiedAccountCode !in state.contacts
                check(!added || state.authority != null) { "Approve this contact on the primary first" }
                check(state.contactPins.size < DeviceState.MAX_CONTACTS) { "Contact limit reached" }
                state.contactPins[contactReference(localId)] = verifiedAccountCode
                if (added) contactsChanged() else checkpoint()
            }
        }
    }

    /** Remove all local aliases and revoke the account's permission to use our delivery keys. */
    @Synchronized
    fun removeContact(account: String) {
        check(state.authority != null && account in state.contacts) { "Select a verified contact on the primary" }
        check(state.unconfirmed?.item?.to != account) { "Resolve the unconfirmed send first" }
        state.contactPins.values.removeAll { it == account }
        state.known.remove(account)
        contactsChanged()
    }

    private fun contactsChanged() {
        state.contactVersion = Math.addExact(state.contactVersion, 1)
        state.publishingContacts = true
        checkpoint()
        publishContacts()
    }

    private fun publishContacts() {
        prepareRoster()
        val list = ContactList(state.contactVersion, state.contacts)
        require(request(10, list.sign(checkNotNull(state.authority), profile)).isEmpty())
        state.publishingContacts = false
        checkpoint()
    }

    private fun syncContacts() {
        if (state.authority != null) {
            if (state.publishingContacts) publishContacts()
            return
        }
        val list = ContactList.parse(request(11), accountCode, profile)
        require(list.version >= state.contactVersion) { "Stale contact approvals" }
        if (list.version == state.contactVersion) {
            require(state.sharedContacts == list.codes) { "Conflicting contact approvals" }
            return
        }
        state.sharedContacts.clear()
        state.sharedContacts.addAll(list.codes)
        state.contactPins.values.retainAll(list.codes)
        state.known.keys.retainAll(list.codes + accountCode)
        state.contactVersion = list.version
        checkpoint()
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

    /** No automatic deletion by default. An explicit rolling limit applies immediately. */
    @Synchronized
    fun setMessageRetention(maxMessages: Int?) {
        state.history.setLimit(maxMessages)
        checkpoint()
    }

    @Synchronized
    fun deleteMessage(sender: String, id: String): Boolean {
        val matches: (PrivateMessage) -> Boolean = { it.from == sender && it.id == id }
        check(state.unconfirmed?.historyTarget?.let { state.approvedHistory[it]?.any(matches) } != true) {
            "Resolve the unconfirmed history transfer first"
        }
        if (!state.history.remove(sender, id)) return false
        state.approvedHistory.entries.forEach { it.setValue(it.value.filterNot(matches)) }
        checkpoint()
        return true
    }

    @Synchronized
    fun reconnect(client: WsspReviewClient) {
        check(!state.revoked && client.route().code() == route)
        channel = PrivateChannel.via(client)
    }

    @Synchronized
    internal fun openStoredTransport(connect: (ByteArray) -> WsspReviewClient): WsspReviewClient {
        check(!state.revoked) { "This device was removed" }
        return connect(checkNotNull(state.enrolment))
    }

    @Synchronized
    fun createLinkInvitation(): String {
        prepareRoster()
        if (state.publishingContacts) publishContacts()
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
            // Only the companion's own authenticated transport can claim its route.
            require(request(9, pairing.routeClaim(keys)).isEmpty())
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
        publishRoster(current.members + added, added.route)
        check(added.route in linkedDevices) { "Pairing expired or route unavailable. Start a new pairing." }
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
        syncContacts()
        refill()
    }

    @Synchronized
    fun unlink(device: String) {
        val roster = state.known.getValue(accountCode)
        require(device != route && device in linkedDevices)
        // A removal can supersede an unresolved addition, including proposals
        // from old vaults that did not record which route was being added.
        publishRoster(roster.members.filterNot { it.route == device }, state.pendingAddition?.takeUnless { it == device })
    }

    @Synchronized
    fun disableSync() {
        publishRoster(state.known.getValue(accountCode).members.take(1))
    }

    @Synchronized
    fun renewDeviceList() {
        finishPublication()
        publishRoster(state.known.getValue(accountCode).members)
    }

    private fun prepareRoster() {
        finishPublication()
        if (state.authority != null) {
            val current = state.known.getValue(accountCode)
            if (current.expiry - now() <= DeviceRoster.DAY / 4) publishRoster(current.members)
        }
    }

    private fun publishRoster(devices: List<DeviceCard>, addition: String? = null) {
        stageRoster(devices, addition)
        finishPublication()
    }

    private fun stageRoster(devices: List<DeviceCard>, addition: String?) {
        val owner = checkNotNull(state.authority) { "Primary device required" }
        val version = Math.addExact(state.known[accountCode]?.version ?: 0L, 1L)
        val next = DeviceRoster(accountCode, version, Math.addExact(now(), DeviceRoster.DAY), devices, profile,
            authority = if (profile.composite) owner.publicCode.raw(profile.signingBytes) else ByteArray(0))
        state.known[accountCode] = DeviceRoster.signedSnapshot(owner.signed(next.body()), accountCode, profile)
        val retained = devices.map { it.route }.toSet()
        state.approvedHistory.keys.retainAll(retained)
        state.approvedAt.keys.retainAll(retained)
        state.unconfirmed?.historyTarget?.let { if (it !in state.approvedHistory) state.unconfirmed = null }
        pairing.cancel()
        state.publishingList = true
        state.pendingAddition = addition
        checkpoint()
    }

    // Ambiguous failures retain the exact signed bytes. Only a specific refusal
    // can replace them, and every replacement consumes a higher revision.
    private fun finishPublication() {
        var refreshed = false
        while (state.publishingList) {
            val proposed = state.known.getValue(accountCode)
            val addition = state.pendingAddition
            try {
                require(request(1, proposed.signedBytes()).isEmpty())
                state.publishingList = false
                state.pendingAddition = null
                checkpoint()
            } catch (rejection: RelayRejected) {
                when {
                    rejection.reason == Rejection.EXPIRED && !refreshed -> {
                        refreshed = true
                        stageRoster(proposed.members, addition)
                    }
                    rejection.reason == Rejection.ROUTE_UNAVAILABLE && addition != null ->
                        stageRoster(proposed.members.filterNot { it.route == addition }, null)
                    else -> throw rejection
                }
            }
        }
    }

    private fun lookup(root: String): Directory {
        if (root == accountCode) prepareRoster()
        val directory = Directory.parse(request(2, root.raw(32)), root, now(), profile, route.takeIf { root == accountCode })
        val newer = directory.roster
        val previous = state.known[root]
        if (previous != null) {
            require(newer.version >= previous.version && newer.members.first() == previous.members.first()) {
                "Stale device list"
            }
            if (previous.version == newer.version) require(previous.body().contentEquals(newer.body()))
        }
        if (root == accountCode) {
            val member = newer.members.singleOrNull { it.route == route }
            require(member == null || member.signing == keys.signer.publicCode) { "Device key changed" }
        }
        if (previous?.version != newer.version) {
            state.known[root] = newer
            if (state.revoked) {
                state.retire()
                channel.retire()
            }
            checkpoint()
        }
        check(!state.revoked) { "This device was removed" }
        return directory
    }

    private fun refill() {
        val time = now()
        if (state.refreshKeysAt <= time) {
            if (keys.remaining > 0 || state.unpublished != null) {
                try {
                    require(request(12).isEmpty())
                } catch (rejection: RelayRejected) {
                    if (rejection.reason == Rejection.BUSY) return // Poll the newly queued copy first.
                    throw rejection
                }
                keys.retainOnly(state.deferred.map { it.key }.toSet())
                state.unpublished = null
            }
            state.refreshKeysAt = Math.addExact(time, DeviceKeys.LIFETIME - DeviceRoster.DAY)
            checkpoint()
        }
        val reserved = state.deferred.size
        if (keys.remaining - reserved > DeviceKeys.CAPACITY / 2 && state.unpublished == null) return
        do {
            val retry = state.unpublished
            val offers = retry ?: keys.newOffers(accountCode, Math.addExact(time, DeviceKeys.LIFETIME), reserved).also {
                state.unpublished = it
                checkpoint() // Keep each seed before giving out its public half.
            }
            if (retry == null || !request(7).contentEquals(digest(offers))) {
                require(request(3, offers).isEmpty())
            }
            state.unpublished = null
        } while (keys.remaining - reserved < DeviceKeys.CAPACITY)
        checkpoint()
    }

    @Synchronized
    fun send(contact: String, text: String): String {
        check(state.unconfirmed == null) { "Resolve the unconfirmed send first" }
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
            item?.let { state.history.checkSpace(it.storedBytes) }
            val mine = lookup(accountCode)
            syncContacts()
            if (item != null) check(peer in state.contacts) { "Contact approval was removed" }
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
                val offer = mine.offers[target] ?: other.offers[target] ?: error("Waiting for fresh recipient keys or mailbox space")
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
        syncContacts()
        val peer = when (head.to) {
            accountCode -> own
            in state.contacts -> lookup(head.to).roster
            else -> null
        }
        if (own.version != head.fromVersion || peer?.version != head.toVersion) {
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
        // A rejection is no proof of non-delivery. Keep the ID and sealed
        // copies until confirmed or explicitly dismissed by the user.
        val result = request(4, pending.bytes)
        require(result.code() == pending.id)
        return confirm(pending)
    }

    private fun confirm(pending: PendingSend): String {
        pending.item?.let {
            it.receivedAt = now()
            state.history.merge(listOf(it))
        }
        pending.historyTarget?.let { state.approvedHistory.remove(it) }
        state.unconfirmed = null
        checkpoint()
        return pending.id
    }

    /** Keep temporary failures retryable. Only acknowledge durable outcomes. */
    @Synchronized
    fun sync(): Int {
        val mine = lookup(accountCode).roster
        syncContacts()
        if (state.unpublished != null && state.refreshKeysAt > now()) refill()
        var added = 0
        for (saved in state.deferred.toList()) {
            added += accept(saved.delivery, mine, saved) ?: continue
            state.deferred.remove(saved)
            checkpoint()
        }
        val parked = mutableSetOf<String>()
        for (index in 0 until DeviceKeys.CAPACITY) {
            val packet = request(5)
            if (packet.isEmpty()) break
            val receipt = digest(packet)
            if (receipt.code() in parked) break
            if (state.lastReceipt?.contentEquals(receipt) != true) {
                val accepted = accept(packet, mine)
                if (accepted == null) {
                    // The local deferral buffer is full. Keep the encrypted
                    // original on the relay and let unrelated traffic pass.
                    require(request(13, receipt).isEmpty())
                    parked.add(receipt.code())
                    continue
                }
                added += accepted
                state.lastReceipt = receipt
                checkpoint() // Commit history, deferral or quarantine with its key and receipt.
            }
            require(request(6, receipt).isEmpty())
        }
        refill()
        return added
    }

    // A null result leaves the original where it is, awaiting a fresh list.
    private fun accept(delivery: ByteArray, mine: DeviceRoster, saved: DeferredCopy? = null): Int? {
        val r = PrivateReader(delivery)
        val snapshot = r.sized()
        val packet = r.rest()
        val overhead = BatchHeader.SIZE + profile.copyOverhead
        require(packet.size in (overhead + 256)..(overhead + 36_864))
        val head = BatchHeader.parse(packet.copyOf(BatchHeader.SIZE), profile)
        require(head.source != route)
        require(head.from == accountCode || head.to == accountCode)
        if (head.to == accountCode) require(mine.version >= head.toVersion)
        val original = DeviceRoster.signedSnapshot(snapshot, head.from, profile)
        require(original.version == head.fromVersion)
        val source = original.member(head.source)
        // A malformed relay response is not evidence that a genuine queued
        // packet is bad. Never acknowledge it or burn a key it merely names.
        val copy = keys.authenticate(packet, source)
        if (saved != null) require(saved.key == copy.key && saved.sender == head.from)
        else require(state.deferred.none { it.key == copy.key }) { "Reserved delivery key" }
        val receivedAt = saved?.receivedAt ?: now()

        fun reject(reason: DeliveryIssue): Int {
            keys.consume(copy.key)
            if (state.rejected.size == DeviceState.MAX_REJECTED) state.rejected.removeAt(0)
            state.rejected.add(RejectedCopy(digest(delivery), reason))
            return 0
        }

        fun defer(): Int? {
            if (saved != null || state.deferred.size >= DeviceState.MAX_DEFERRED) return null
            state.deferred.add(DeferredCopy(head.from, copy.key, delivery, receivedAt))
            return 0
        }

        val sender = when {
            head.history -> {
                if (!mine.member(route).history || !state.historyAllowed || state.imported ||
                    head.source != mine.members.first().route || head.fromVersion != head.toVersion) {
                    return reject(DeliveryIssue.UNAPPROVED)
                }
                mine
            }
            head.from == accountCode -> {
                if (head.to !in state.contacts) return reject(DeliveryIssue.UNAPPROVED)
                mine
            }
            else -> {
                if (head.from !in state.contacts) return reject(DeliveryIssue.UNAPPROVED)
                require(packet.size <= overhead + 2304 && delivery.size <= 24 * 1024)
                try {
                    lookup(head.from).roster
                } catch (_: ExpiredDeviceList) {
                    return defer()
                } catch (failure: RelayRejected) {
                    when (failure.reason) {
                        Rejection.EXPIRED, Rejection.APPROVAL_REQUIRED -> return defer()
                        else -> throw failure
                    }
                }
            }
        }
        if (sender.version < head.fromVersion) {
            require(head.from != accountCode) { "Stale local device list" }
            return defer()
        }
        if (source !in sender.members) return reject(DeliveryIssue.REMOVED)
        // Only local, authenticated content processing can reject a packet.
        // Network, capacity and checkpoint failures escape without a receipt.
        val count = try {
            val plaintext = copy.open()
            val decoded = try { PrivateHistory.decode(plaintext, head) } finally { plaintext.fill(0) }
            decoded.forEach { it.receivedAt = receivedAt }
            state.history.merge(decoded, state.unconfirmed?.item?.storedBytes ?: 0)
        } catch (failure: Exception) {
            when (failure) {
                is HistoryFullException -> throw failure
                is InvalidCipherTextException, is RuntimeCryptoException, is IllegalArgumentException,
                is IllegalStateException, is CharacterCodingException -> return reject(DeliveryIssue.INVALID_CONTENT)
                else -> throw failure
            }
        }
        keys.consume(copy.key)
        if (head.history) state.imported = true
        return count
    }

    private fun request(operation: Int, body: ByteArray = ByteArray(0)): ByteArray {
        check(!state.revoked) { "This device is no longer authorised" }
        val response = channel.exchange("PZP${profile.version}".toByteArray() + operation.toByte() + body)
        require(response.size in 1..65_456)
        if (response[0].toInt() != 0) {
            require(response[0].toInt() == 1 && response.size in 1..2) { "Invalid relay response" }
            val reason = if (response.size == 2) Rejection.entries.getOrNull(response[1].toInt()) else null
            throw RelayRejected(reason ?: Rejection.INVALID)
        }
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
