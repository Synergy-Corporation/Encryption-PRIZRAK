package dev.wirepost.prizrak

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CompositeIdentityTest {
    private val v3 = MessageProfile.COMPOSITE

    @Test
    fun bothOfficialExamplesVerifyOnlyUnderTheCorrectContext() {
        val path = "tools/wssp-backend-test-service/test/data/rfc10073-ml-dsa-65-ed25519.json"
        val ref = listOf(File(path), File("../$path")).first { it.isFile }
        val json = Json.parseToJsonElement(ref.readText()).jsonObject
        fun bytes(name: String) = Base64.getDecoder().decode(json.getValue(name).jsonPrimitive.content)
        val pk = bytes("pk")
        val msg = bytes("m")
        val ctx = bytes("ctx")
        val noContext = ByteArray(0)
        assertTrue(CompositeIdentity.verify(pk, msg, bytes("s"), noContext))
        assertTrue(CompositeIdentity.verify(pk, msg, bytes("sWithContext"), ctx))
        assertFalse(CompositeIdentity.verify(pk, msg, bytes("s"), ctx))
        assertFalse(CompositeIdentity.verify(pk, msg, bytes("sWithContext"), noContext))
        assertFalse(CompositeIdentity.verify(pk, msg, bytes("sWithContext")))
        assertFalse(CompositeIdentity.verify(pk, msg, bytes("s"), ByteArray(256)))
    }

    @Test
    fun bothComponentsAndTheirPinnedAccountAreRequiredEvenAfterSeedRestore() {
        val owner = LocalSigner(v3)
        val other = LocalSigner(v3)
        val body = "PZK3 synthetic signed bytes".toByteArray()
        val signature = owner.sign(body)
        val foreign = other.sign(body)
        val encoded = ByteArrayOutputStream().also { owner.save(DataOutputStream(it)) }.toByteArray()
        assertEquals(64, encoded.size)
        val restored = try { LocalSigner.load(DataInputStream(ByteArrayInputStream(encoded)), v3) }
            finally { encoded.fill(0) }
        try {
            val ml = CompositeIdentity.ML_SIGNATURE
            val key = owner.publicCode.raw(v3.signingBytes)
            assertEquals(3373, signature.size)
            assertEquals(owner.publicCode, restored.publicCode)
            assertEquals(owner.accountCode, restored.accountCode)
            assertNotEquals(owner.accountCode, other.accountCode)
            assertArrayEquals(body, verified(body + signature, restored.publicCode, v3))
            assertArrayEquals(body, verified(restored.signed(body), owner.publicCode, v3))
            for (wrong in listOf(
                signature.copyOf(ml), signature.copyOfRange(ml, signature.size), signature + 0.toByte(),
                signature.copyOf(ml) + foreign.copyOfRange(ml, foreign.size),
                foreign.copyOf(ml) + signature.copyOfRange(ml, signature.size),
            )) {
                assertFalse(CompositeIdentity.verify(key, body, wrong))
                assertThrows(IllegalArgumentException::class.java) { verified(body + wrong, owner.publicCode, v3) }
            }
            for (offset in listOf(0, CompositeIdentity.ML_PUBLIC)) {
                val wrong = key.copyOf().also { it[offset] = (it[offset].toInt() xor 1).toByte() }
                assertNotEquals(owner.accountCode, compositeAccount(wrong.code()))
                assertFalse(CompositeIdentity.verify(wrong, body, signature))
            }
            assertThrows(IllegalArgumentException::class.java) {
                verified(body + signature, key.takeLast(32).toByteArray().code(), MessageProfile.HYBRID)
            }
        } finally { owner.discard(); other.discard(); restored.discard() }
    }

    @Test
    fun repeatedExportsDoNotWipeOrReuseAnotherKeysSeed() {
        val initial = LocalSigner(v3)
        val publicCode = initial.publicCode
        var active = initial
        try {
            repeat(5) {
                val seed = ByteArrayOutputStream().also { active.save(DataOutputStream(it)) }.toByteArray()
                val restored = try {
                    assertTrue(seed.take(32).any { it.toInt() != 0 })
                    assertFalse(seed.copyOf(32).contentEquals(seed.copyOfRange(32, 64)))
                    LocalSigner.load(DataInputStream(ByteArrayInputStream(seed)), v3)
                } finally { seed.fill(0) }
                active.discard()
                active = restored
                assertEquals(publicCode, active.publicCode)
                val value = "PZR3 synthetic round $it".toByteArray()
                assertArrayEquals(value, verified(active.signed(value), publicCode, v3))
            }
        } finally { active.discard() }
    }

    @Test
    fun noComponentCanBeReusedBetweenTheAccountAndDevices() {
        val keys = List(3) { LocalSigner(v3) }
        try {
            val (root, a, b) = keys.map { it.publicCode.raw(v3.signingBytes) }
            val member = DeviceCard(ByteArray(16).code(), a.code())
            val route = ByteArray(16) { 1 }.code()
            requireIndependentKeys(root, listOf(member, DeviceCard(route, b.code())))
            for (existing in listOf(root, a)) {
                val split = CompositeIdentity.ML_PUBLIC
                val reuseMl = existing.copyOf(split) + b.copyOfRange(split, b.size)
                val reuseEd = b.copyOf(split) + existing.copyOfRange(split, existing.size)
                for (invalid in listOf(reuseMl, reuseEd)) {
                    assertThrows(IllegalArgumentException::class.java) {
                        requireIndependentKeys(root, listOf(member, DeviceCard(route, invalid.code())))
                    }
                }
            }
        } finally { keys.forEach { it.discard() } }
    }

    @Test
    fun pinnedPublicKeyBindsTheWholeRosterAndBlocksAReplacementOrOlderSuite() {
        val owner = LocalSigner(v3)
        val thief = LocalSigner(v3)
        val device = LocalSigner(v3)
        try {
            val list = listOf(DeviceCard(ByteArray(16).code(), device.publicCode))
            val id = owner.accountCode
            fun publish(signer: LocalSigner): ByteArray = signer.signed(
                DeviceRoster(id, 1, 2, list, v3, authority = signer.publicCode.raw(v3.signingBytes)).body())
            val bytes = publish(owner)
            assertEquals(list, DeviceRoster.parse(bytes, id, 1, v3).members)
            assertThrows(IllegalArgumentException::class.java) { DeviceRoster.parse(publish(thief), id, 1, v3) }
            assertThrows(IllegalArgumentException::class.java) { DeviceRoster.parse(bytes, thief.accountCode, 1, v3) }
            assertThrows(IllegalArgumentException::class.java) { DeviceRoster.parse(bytes, id, 1, MessageProfile.HYBRID) }
            for (index in listOf(36, 36 + CompositeIdentity.ML_PUBLIC, bytes.size - v3.signatureBytes, bytes.lastIndex)) {
                val bad = bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
                assertThrows(IllegalArgumentException::class.java) { DeviceRoster.parse(bad, id, 1, v3) }
            }
        } finally { owner.discard(); thief.discard(); device.discard() }
    }
}
