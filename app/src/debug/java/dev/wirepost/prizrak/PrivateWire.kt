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

internal data class DeviceCard(
    val route: String, val signing: String, val history: Boolean = false, val paused: Boolean = false,
) {
    fun bytes(profile: MessageProfile): ByteArray {
        val flags = (if (history) 1 else 0) or (if (paused) 2 else 0)
        return route.raw(16) + signing.raw(profile.signingBytes) + flags.toByte()
    }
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
    internal val offerBytes get() = keyBytes + 16 + signatureBytes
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
        require(members.size in 1..5 && version > 0 && !members.first().history && !members.first().paused)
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

        fun parse(
            bytes: ByteArray, trustedRoot: String, now: Long, profile: MessageProfile, removalOf: String? = null,
        ): DeviceRoster {
            val list = signedSnapshot(bytes, trustedRoot, profile)
            require(list.expiry > now || (removalOf != null && list.members.none { it.route == removalOf })) {
                "Refresh the signed device list"
            }
            require(list.expiry - now <= DAY + 120_000) { "Device list expiry too far in the future" }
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
            val members = List(count) {
                val route = r.take(16).code()
                val signing = r.take(profile.signingBytes).code()
                val flags = r.byte().also { require(it in 0..3) }
                DeviceCard(route, signing, history = flags and 1 != 0, paused = flags and 2 != 0)
            }
            r.end()
            return DeviceRoster(trustedRoot, version, expires, members, profile, bytes.copyOf(), authority).also {
                require(it.body().contentEquals(bytes.copyOf(bytes.size - profile.signatureBytes)))
            }
        }
    }
}

/** Only independently verified account codes are shared. Address-book names stay local. */
internal class ContactList(val version: Long, val codes: Set<String>) {
    fun sign(owner: LocalSigner, profile: MessageProfile): ByteArray {
        require(version > 0 && codes.size <= DeviceState.MAX_CONTACTS && owner.accountCode !in codes)
        val data = ByteBuffer.allocate(46 + profile.authorityBytes + 32 * codes.size)
        data.put("PZC${profile.version}".toByteArray()).put(owner.accountCode.raw(32))
        if (profile.composite) data.put(owner.publicCode.raw(profile.signingBytes))
        data.putLong(version).putShort(codes.size.toShort())
        codes.sorted().forEach { data.put(it.raw(32)) }
        return owner.signed(data.array())
    }

    companion object {
        fun parse(bytes: ByteArray, account: String, profile: MessageProfile): ContactList {
            val reader = readAccountSignature(bytes, account, profile)
            reader.tag("PZC${profile.version}")
            require(reader.take(32).code() == account)
            reader.take(profile.authorityBytes)
            val version = reader.long()
            val count = (reader.byte() shl 8) or reader.byte()
            require(count <= DeviceState.MAX_CONTACTS)
            val codes = List(count) { reader.take(32).code() }.toSet()
            reader.end()
            require(account !in codes && codes.size == count)
            return ContactList(version, codes)
        }
    }
}

internal class KeyOffer(val publicKey: ByteArray, val expiry: Long)

internal class Directory(val roster: DeviceRoster, val offers: Map<String, KeyOffer>) {
    companion object {
        fun parse(
            data: ByteArray, root: String, now: Long, profile: MessageProfile, removalOf: String? = null,
        ): Directory {
            val r = PrivateReader(data)
            val roster = DeviceRoster.parse(r.sized(), root, now, profile, removalOf)
            val offers = mutableMapOf<String, KeyOffer>()
            for (device in roster.members) {
                when (r.byte()) {
                    0 -> Unit
                    1 -> {
                        val pub = r.take(profile.keyBytes)
                        require(pub.any { it != 0.toByte() })
                        val serial = r.long()
                        val expiry = r.long()
                        val input = keyInput(profile, root, device.route, pub, serial, expiry)
                        verified(input + r.take(profile.signatureBytes), device.signing, profile)
                        require(expiry - now <= DeviceKeys.LIFETIME + 120_000) { "Invalid key expiry" }
                        if (expiry > now) offers[device.route] = KeyOffer(pub, expiry)
                    }
                    else -> throw IllegalArgumentException("Invalid key offer")
                }
            }
            r.end()
            return Directory(roster, offers)
        }
    }
}

internal fun keyInput(profile: MessageProfile, root: String, route: String, pub: ByteArray, serial: Long, expiry: Long) =
    "PZK${profile.version}".toByteArray() + root.raw(32) + route.raw(16) + pub + u64(serial) + u64(expiry)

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
    private var signingKey: LocalSigner? = LocalSigner(profile),
) {
    companion object {
        const val CAPACITY = 128
        const val LIFETIME = DeviceRoster.DAY * 7
    }
    val signer get() = checkNotNull(signingKey) { "Removed device" }
    var lastSerial = 0L
    private val hpke = HPKE(HPKE.mode_base, profile.kem, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
    private val info = "PRIZRAK private message v${profile.version}".toByteArray()
    private val pending = mutableMapOf<String, AsymmetricCipherKeyPair>()
    val remaining get() = pending.size
    fun contains(reference: String) = reference in pending

    fun newOffers(root: String, expiry: Long = System.currentTimeMillis() + LIFETIME, reserved: Int = 0): ByteArray {
        require(reserved in 0..minOf(remaining, DeviceState.MAX_DEFERRED))
        val count = minOf(profile.uploadLimit, CAPACITY - (remaining - reserved))
        require(count in 1..CAPACITY)
        val output = ByteBuffer.allocate(1 + count * profile.offerBytes).put(count.toByte())
        repeat(count) {
            val pair = hpke.generatePrivateKey()
            val pub = hpke.serializePublicKey(pair.public)
            val ref = profile.reference(pub).code()
            require(pending.putIfAbsent(ref, pair) == null)
            lastSerial = Math.addExact(lastSerial, 1)
            output.put(pub).putLong(lastSerial).putLong(expiry)
                .put(signer.sign(keyInput(profile, root, route, pub, lastSerial, expiry)))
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

    // Only a copy with a verified outer signature and a matching local key
    // can be deferred or retired after a failed HPKE open.
    class AuthenticatedCopy(val key: String, val open: () -> ByteArray)

    fun authenticate(packet: ByteArray, sender: DeviceCard): AuthenticatedCopy {
        val r = PrivateReader(verified(packet, sender.signing, profile))
        val header = r.take(BatchHeader.SIZE)
        require(r.take(16).code() == route)
        val ref = r.take(profile.referenceBytes)
        val privateKey = pending[ref.code()] ?: error("No unused device key for this copy")
        val enc = r.take(profile.encBytes)
        val sealed = r.rest()
        return AuthenticatedCopy(ref.code()) {
            hpke.setupBaseR(enc, privateKey, info).open(header + route.raw(16) + ref, sealed)
        }
    }

    fun open(packet: ByteArray, sender: DeviceCard): Pair<String, ByteArray> =
        authenticate(packet, sender).let { it.key to it.open() }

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
        val count = input.readInt().also { require(it in 0..(CAPACITY + DeviceState.MAX_DEFERRED)) }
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

    fun retainOnly(reserved: Set<String>) {
        check(pending.keys.containsAll(reserved))
        pending.keys.retainAll(reserved)
    }

    fun consume(key: String) = check(pending.remove(key) != null)
    fun discard() = pending.clear()
    fun retireIdentity() {
        discard()
        signingKey?.discard()
        signingKey = null
    }
}
