package dev.wirepost.prizrak

import java.security.MessageDigest
import java.security.SecureRandom

/** Transfer these public values over a trusted channel such as a local QR scan. */
class LinkRequest internal constructor(val response: String, val comparison: String)

/** A companion may finish a request after a restart. Primary invitations are always volatile. */
internal class LinkIntent(val root: String, val version: Long, val wantsHistory: Boolean) {
    fun validate(roster: DeviceRoster, keys: DeviceKeys) {
        val me = roster.member(keys.route)
        check(roster.root == root && roster.version > version && me != roster.members.first())
        check(me.signing == keys.signer.publicCode && (!me.history || wantsHistory))
    }
}

internal class DeviceApproval(
    private val authority: LocalSigner?,
    private val profile: MessageProfile = MessageProfile.CLASSIC,
    private val now: () -> Long,
) {
    private companion object {
        const val LIFETIME_MS = 120_000L
        const val CLOCK_SKEW_MS = 120_000L
    }
    private var challenge: ByteArray? = null
    private var startedNanos = 0L
    var requested: LinkIntent? = null
        private set

    private data class Invitation(val root: String, val version: Long, val expires: Long, val hash: ByteArray)

    fun invite(current: DeviceRoster): String {
        val owner = checkNotNull(authority) { "Only the primary device can invite" }
        val nonce = ByteArray(16).also(SecureRandom()::nextBytes)
        val bytes = owner.signed(
            "PZI${profile.version}".toByteArray() + current.root.raw(32) + nonce + u64(current.version) + u64(now() + LIFETIME_MS),
        )
        startedNanos = System.nanoTime()
        challenge = bytes
        return bytes.code()
    }

    private fun read(bytes: ByteArray): Invitation {
        val root = bytes.copyOfRange(4, 36).code()
        val r = PrivateReader(verified(bytes, root))
        r.tag("PZI${profile.version}")
        r.take(48)
        val version = r.long()
        val expiry = r.long()
        r.end()
        // Only the companion can be behind the issuer. It has no power to extend approval.
        val limit = if (authority == null) LIFETIME_MS + CLOCK_SKEW_MS else LIFETIME_MS
        require(expiry - now() in 1..limit) { "Invitation expired or clock out of range" }
        return Invitation(root, version, expiry, digest(bytes))
    }

    fun invitationQr(scanned: String): PairingQr {
        val invitation = read(scanned.raw(132))
        return PairingQr(scanned, true, false, invitation.hash.copyOf(16).code())
    }

    fun responseQr(response: String): PairingQr {
        val bytes = response.raw(149)
        return PairingQr(response, false, bytes[84].toInt() == 1, comparison(bytes))
    }

    fun request(scanned: String, keys: DeviceKeys, includeHistory: Boolean): LinkRequest {
        check(authority == null && profile == keys.profile)
        val offer = read(scanned.raw(132))
        val card = DeviceCard(keys.route, keys.signer.publicCode, includeHistory)
        val answer = keys.signer.signed("PZL${profile.version}".toByteArray() + offer.hash + card.bytes())
        requested = LinkIntent(offer.root, offer.version, includeHistory)
        return LinkRequest(answer.code(), comparison(answer))
    }

    fun approve(current: DeviceRoster, response: String, compared: String, grantHistory: Boolean): DeviceCard {
        val card = inspect(current, response, consume = true)
        require(MessageDigest.isEqual(comparison(response.raw(149)).toByteArray(), compared.toByteArray())) {
            "Pairing code mismatch"
        }
        require(!grantHistory || card.history)
        return card.copy(history = grantHistory)
    }

    fun inspect(current: DeviceRoster, response: String, consume: Boolean = false): DeviceCard {
        val original = checkNotNull(challenge) { "No outstanding invitation" }
        if (consume) challenge = null // One approval attempt, even when the code is wrong.
        require(System.nanoTime() - startedNanos in 0 until LIFETIME_MS * 1_000_000L)
        val offer = read(original)
        require(offer.root == current.root && offer.version == current.version)
        val bytes = response.raw(149)
        val signing = bytes.copyOfRange(52, 84).code()
        val r = PrivateReader(verified(bytes, signing))
        r.tag("PZL${profile.version}")
        require(r.take(32).contentEquals(offer.hash))
        val route = r.take(16).code()
        require(r.take(32).code() == signing)
        val requestedHistory = r.byte()
        r.end()
        require(requestedHistory in 0..1)
        require(current.members.none { it.route == route || it.signing == signing })
        return DeviceCard(route, signing, requestedHistory == 1)
    }

    fun cancel() { challenge = null }

    private fun comparison(answer: ByteArray): String =
        digest("PZ-PAIR-${profile.version}".toByteArray() + answer).copyOf(16).code()
}
