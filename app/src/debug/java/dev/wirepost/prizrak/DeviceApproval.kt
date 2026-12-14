package dev.wirepost.prizrak

import java.security.MessageDigest
import java.security.SecureRandom

/** Transfer these public values over a trusted channel such as a local QR scan. */
class LinkRequest internal constructor(val response: String, val comparison: String)

internal class DeviceApproval(private val authority: LocalSigner?, private val now: () -> Long) {
    private companion object {
        const val LIFETIME_MS = 120_000L
        const val CLOCK_SKEW_MS = 120_000L
    }
    private var challenge: ByteArray? = null
    private var startedNanos = 0L
    private var requested: Invitation? = null
    var wantsHistory = false
        private set

    private data class Invitation(val root: String, val version: Long, val expires: Long, val hash: ByteArray)

    fun invite(current: DeviceRoster): String {
        val owner = checkNotNull(authority) { "Only the primary device can invite" }
        val nonce = ByteArray(16).also(SecureRandom()::nextBytes)
        val bytes = owner.signed(
            "PZI1".toByteArray() + current.root.raw(32) + nonce + u64(current.version) + u64(now() + LIFETIME_MS),
        )
        startedNanos = System.nanoTime()
        challenge = bytes
        return bytes.code()
    }

    private fun read(bytes: ByteArray): Invitation {
        val root = bytes.copyOfRange(4, 36).code()
        val r = PrivateReader(verified(bytes, root))
        r.tag("PZI1")
        r.take(48)
        val version = r.long()
        val expiry = r.long()
        r.end()
        // Only the companion can be behind the issuer. It has no power to extend approval.
        val limit = if (authority == null) LIFETIME_MS + CLOCK_SKEW_MS else LIFETIME_MS
        require(expiry - now() in 1..limit) { "Invitation expired or clock out of range" }
        return Invitation(root, version, expiry, digest(bytes))
    }

    fun request(scanned: String, keys: DeviceKeys, includeHistory: Boolean): LinkRequest {
        check(authority == null)
        val offer = read(scanned.raw(132))
        val card = DeviceCard(keys.route, keys.signer.publicCode, includeHistory)
        val answer = keys.signer.signed("PZL1".toByteArray() + offer.hash + card.bytes())
        requested = offer
        wantsHistory = includeHistory
        return LinkRequest(answer.code(), comparison(answer))
    }

    fun requestedRoot(): String = checkNotNull(requested).root

    fun validateApproval(roster: DeviceRoster, keys: DeviceKeys) {
        val offer = checkNotNull(requested)
        val me = roster.member(keys.route)
        check(roster.root == offer.root && roster.version > offer.version)
        check(me.signing == keys.signer.publicCode && (!me.history || wantsHistory))
    }

    fun approve(current: DeviceRoster, response: String, compared: String, grantHistory: Boolean): DeviceCard {
        val original = checkNotNull(challenge) { "No outstanding invitation" }
        challenge = null // One attempt, even when the code is wrong.
        require(System.nanoTime() - startedNanos in 0 until LIFETIME_MS * 1_000_000L)
        val offer = read(original)
        require(offer.root == current.root && offer.version == current.version)
        val bytes = response.raw(149)
        require(MessageDigest.isEqual(comparison(bytes).toByteArray(), compared.toByteArray())) { "Pairing code mismatch" }
        val signing = bytes.copyOfRange(52, 84).code()
        val r = PrivateReader(verified(bytes, signing))
        r.tag("PZL1")
        require(r.take(32).contentEquals(offer.hash))
        val route = r.take(16).code()
        require(r.take(32).code() == signing)
        val requestedHistory = r.byte()
        r.end()
        require(requestedHistory in 0..1 && (!grantHistory || requestedHistory == 1))
        require(current.members.none { it.route == route || it.signing == signing })
        return DeviceCard(route, signing, grantHistory)
    }

    fun cancel() { challenge = null }

    private fun comparison(answer: ByteArray): String =
        digest("PZ-PAIR-1".toByteArray() + answer).copyOf(16).code()
}
