package dev.wirepost.prizrak

import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.hpke.HPKE

// Local identifiers are canonical base64url. On the wire every ID has a fixed byte width.
internal fun ByteArray.code(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(this)
internal fun String.raw(size: Int): ByteArray {
    require(length == (size * 8 + 5) / 6)
    return Base64.getUrlDecoder().decode(this).also { require(it.size == size && it.code() == this) }
}

internal fun digest(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
internal fun u64(n: Long): ByteArray = ByteBuffer.allocate(8).putLong(n).array()
internal fun sized(data: ByteArray): ByteArray {
    require(data.size <= 65535)
    return ByteBuffer.allocate(2 + data.size).putShort(data.size.toShort()).put(data).array()
}

internal class PrivateReader(bytes: ByteArray) {
    private val input = ByteBuffer.wrap(bytes)
    fun take(count: Int): ByteArray {
        require(count in 0..input.remaining()) { "Invalid private frame length" }
        return ByteArray(count).also(input::get)
    }
    fun tag(value: String) = require(take(4).contentEquals(value.toByteArray()))
    fun byte(): Int = take(1)[0].toInt() and 255
    fun long(): Long = ByteBuffer.wrap(take(8)).long.also { require(it > 0) }
    fun sized(): ByteArray = take((byte() shl 8) or byte())
    fun rest(): ByteArray = take(input.remaining())
    fun end() = require(!input.hasRemaining()) { "Unexpected trailing bytes" }
}

internal data class DeviceCard(val route: String, val signing: String, val history: Boolean = false) {
    fun bytes(profile: MessageProfile) = route.raw(16) + signing.raw(profile.signingBytes) + (if (history) 1 else 0).toByte()
}

/** One exact signed format per account. There is no automatic fallback to a different KEM. */
enum class MessageProfile(val version: Int, internal val kem: Short, val keyBytes: Int, val encBytes: Int) {
    CLASSIC(1, HPKE.kem_X25519_SHA256, 32, 32),
    HYBRID(2, HPKE.kem_MLKEM768_X25519, 1216, 1120),
    COMPOSITE(3, HPKE.kem_MLKEM768_X25519, 1216, 1120);

    internal val composite get() = this == COMPOSITE
    internal val comparisonBytes get() = if (composite) 32 else 16
    internal val signingBytes get() = if (composite) CompositeIdentity.PUBLIC else 32
    internal val signatureBytes get() = if (composite) CompositeIdentity.SIGNATURE else 64
    internal val authorityBytes get() = if (composite) signingBytes else 0
    internal val referenceBytes get() = if (composite) 48 else keyBytes
    internal val copyOverhead get() = 16 + referenceBytes + encBytes + 16 + signatureBytes
    internal val offerBytes get() = keyBytes + signatureBytes
    internal val uploadLimit get() = when (this) {
        CLASSIC -> DeviceKeys.CAPACITY
        HYBRID -> 32
        COMPOSITE -> 14
    }
    internal fun listBytes(count: Int) = 53 + authorityBytes + count * (17 + signingBytes) + signatureBytes
    internal val invitationBytes get() = 68 + authorityBytes + signatureBytes
    internal val responseBytes get() = 53 + signingBytes + signatureBytes

    // Only the copy uses a compact reference. The signed offer always contains the complete HPKE key.
    internal fun reference(key: ByteArray): ByteArray {
        require(key.size == keyBytes)
        return if (composite) MessageDigest.getInstance("SHA-384").digest("PZF3".toByteArray() + key) else key
    }
}

internal class DeviceRoster(
    val root: String,
    val version: Long,
    val expiry: Long,
    val members: List<DeviceCard>,
    val profile: MessageProfile = MessageProfile.CLASSIC,
    private val signed: ByteArray? = null,
    private val authority: ByteArray = ByteArray(0),
) {
    fun signedBytes() = checkNotNull(signed).copyOf()

    fun body(): ByteArray {
        require(members.size in 1..5 && version > 0 && !members.first().history)
        require(members.distinctBy { it.route }.size == members.size)
        require(members.distinctBy { it.signing }.size == members.size)
        require(authority.size == profile.authorityBytes)
        if (profile.composite) requireIndependentKeys(authority, members)
        val head = "PZR${profile.version}".toByteArray() + root.raw(32) + authority +
            u64(version) + u64(expiry) + members.size.toByte()
        return members.fold(head) { bytes, card -> bytes + card.bytes(profile) }
    }

    fun member(route: String) = members.singleOrNull { it.route == route } ?: error("Device is not approved")

    companion object {
        const val DAY = 86_400_000L

        fun parse(bytes: ByteArray, trustedRoot: String, now: Long, profile: MessageProfile): DeviceRoster {
            val list = signedSnapshot(bytes, trustedRoot, profile)
            require(list.expiry > now && list.expiry - now <= DAY + 120_000) { "Refresh the signed device list" }
            return list
        }

        // Verifies a queued packet's original membership, never a source of current authorisation.
        fun signedSnapshot(bytes: ByteArray, trustedRoot: String, profile: MessageProfile): DeviceRoster {
            require(bytes.size in profile.listBytes(1)..profile.listBytes(5))
            val r = readAccountSignature(bytes, trustedRoot, profile)
            r.tag("PZR${profile.version}")
            require(r.take(32).code() == trustedRoot)
            val authority = r.take(profile.authorityBytes)
            val version = r.long()
            val expires = r.long()
            val count = r.byte().also { require(it in 1..5) }
            val members = List(count) { DeviceCard(r.take(16).code(), r.take(profile.signingBytes).code(), r.byte() == 1) }
            r.end()
            return DeviceRoster(trustedRoot, version, expires, members, profile, bytes.copyOf(), authority).also {
                require(it.body().contentEquals(bytes.copyOf(bytes.size - profile.signatureBytes)))
            }
        }
    }
}

internal class Directory(val roster: DeviceRoster, val offers: Map<String, ByteArray>) {
    companion object {
        fun parse(data: ByteArray, root: String, now: Long, profile: MessageProfile): Directory {
            val r = PrivateReader(data)
            val roster = DeviceRoster.parse(r.sized(), root, now, profile)
            val offers = mutableMapOf<String, ByteArray>()
            for (device in roster.members) {
                when (r.byte()) {
                    0 -> Unit
                    1 -> {
                        val pub = r.take(profile.keyBytes)
                        require(pub.any { it != 0.toByte() })
                        verified(keyInput(profile, root, device.route, pub) + r.take(profile.signatureBytes), device.signing, profile)
                        offers[device.route] = pub
                    }
                    else -> error("Invalid key offer")
                }
            }
            r.end()
            return Directory(roster, offers)
        }
    }
}

internal fun keyInput(profile: MessageProfile, root: String, route: String, pub: ByteArray) =
    "PZK${profile.version}".toByteArray() + root.raw(32) + route.raw(16) + pub

internal data class BatchHeader(
    val history: Boolean, val id: String, val from: String, val source: String,
    val fromVersion: Long, val to: String, val toVersion: Long,
    val profile: MessageProfile,
) {
    fun bytes() = "PZB${profile.version}".toByteArray() + (if (history) 2 else 1).toByte() + id.raw(16) +
        from.raw(32) + source.raw(16) + u64(fromVersion) + to.raw(32) + u64(toVersion)

    companion object {
        const val SIZE = 117
        fun parse(data: ByteArray, profile: MessageProfile): BatchHeader {
            val r = PrivateReader(data)
            r.tag("PZB${profile.version}")
            val kind = r.byte().also { require(it in 1..2) }
            val head = BatchHeader(
                kind == 2, r.take(16).code(), r.take(32).code(), r.take(16).code(),
                r.long(), r.take(32).code(), r.long(), profile,
            )
            r.end()
            require(head.history == (head.from == head.to))
            return head
        }
    }
}

/** One RFC 9180 context per copy. Signing covers the independently verified sender, target and ciphertext. */
internal class DeviceKeys(
    val route: String,
    val profile: MessageProfile = MessageProfile.CLASSIC,
    val signer: LocalSigner = LocalSigner(profile),
) {
    companion object { const val CAPACITY = 128 }
    private val hpke = HPKE(HPKE.mode_base, profile.kem, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
    private val info = "PRIZRAK private message v${profile.version}".toByteArray()
    private val pending = mutableMapOf<String, AsymmetricCipherKeyPair>()
    val remaining get() = pending.size

    fun newOffers(root: String): ByteArray {
        val count = minOf(profile.uploadLimit, CAPACITY - remaining)
        require(count in 1..CAPACITY)
        val output = ByteBuffer.allocate(1 + count * profile.offerBytes).put(count.toByte())
        repeat(count) {
            val pair = hpke.generatePrivateKey()
            val pub = hpke.serializePublicKey(pair.public)
            val ref = profile.reference(pub).code()
            require(pending.putIfAbsent(ref, pair) == null)
            output.put(pub).put(signer.sign(keyInput(profile, root, route, pub)))
        }
        return output.array()
    }

    fun seal(header: BatchHeader, target: String, prekey: ByteArray, padded: ByteArray): ByteArray {
        require(header.profile == profile && prekey.size == profile.keyBytes)
        val routing = target.raw(16) + profile.reference(prekey)
        val aad = header.bytes() + routing
        val context = hpke.setupBaseS(hpke.deserializePublicKey(prekey), info)
        val sealed = context.encapsulation + context.seal(aad, padded)
        return routing + sealed + signer.sign(aad + sealed)
    }

    fun open(packet: ByteArray, sender: DeviceCard): Pair<String, ByteArray> {
        val r = PrivateReader(verified(packet, sender.signing, profile))
        val header = r.take(BatchHeader.SIZE)
        require(r.take(16).code() == route)
        val ref = r.take(profile.referenceBytes)
        val privateKey = pending[ref.code()] ?: error("No unused device key for this copy")
        val context = hpke.setupBaseR(r.take(profile.encBytes), privateKey, info)
        val plaintext = context.open(header + route.raw(16) + ref, r.rest())
        return ref.code() to plaintext
    }

    // The provider can reconstruct either kind of one-use pair from its 32-byte seed.
    fun saveUnused(output: DataOutputStream) {
        output.writeInt(remaining)
        for (pair in pending.values) {
            val seed = hpke.serializePrivateKey(pair.private)
            try {
                check(seed.size == 32)
                output.write(seed)
            } finally { seed.fill(0) }
        }
    }

    fun loadUnused(input: DataInputStream) {
        check(pending.isEmpty())
        val count = input.readInt().also { require(it in 0..CAPACITY) }
        val seed = ByteArray(32)
        try {
            repeat(count) {
                input.readFully(seed)
                val pair = hpke.deserializePrivateKey(seed, null)
                val pub = hpke.serializePublicKey(pair.public)
                require(pending.putIfAbsent(profile.reference(pub).code(), pair) == null)
            }
        } finally { seed.fill(0) }
    }

    // Retire only after authenticity, target, structure and replay checks all succeed.
    fun consume(key: String) = check(pending.remove(key) != null)
    fun discard() = pending.clear()
}
