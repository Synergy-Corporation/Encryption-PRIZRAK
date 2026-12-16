package dev.wirepost.prizrak

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.hpke.HPKE
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class PrivateHpkeTest {
    // Public inputs from draft-ietf-hpke-pq-05, A.5.1 and the sequence-zero example.
    // This vector uses ChaCha20-Poly1305. Wirepost's message profile uses AES-256-GCM.
    @Test
    fun hybridMatchesDraftRecipientEncapsulationAndCiphertext() {
        val hpke = HPKE(HPKE.mode_base, HPKE.kem_MLKEM768_X25519, HPKE.kdf_HKDF_SHA256, HPKE.aead_CHACHA20_POLY1305)
        val ikmR = hex("c8575d137deab99ac98fb0873048c83c3a1f47ef5b409f609c0ca652f58c83e0")
        val ikmE = hex("c82228383c9fb887f7d8b332c28262024eda5b6b0ecd2325fe662daffc0594fa" +
            "d4990e7c8d13812137d06ba7017453de675ab0388d418853617f3ca58cc5daf3")
        val info = "4f6465206f6e2061204772656369616e2055726e".toByteArray()
        val plaintext = "4265617574792069732074727574682c20747275746820626561757479".toByteArray()
        val aad = "Count-0".toByteArray()
        val recipient = hpke.deriveKeyPair(ikmR)
        val pub = hpke.serializePublicKey(recipient.public)
        assertArrayEquals(hex("ad42b3d8669605eb351273b945e2f4bfe62986517b411e606c225d96d4de9099"), digest(pub))
        val sender = hpke.setupBaseS(recipient.public, info, ikmE)
        val enc = sender.encapsulation
        assertArrayEquals(hex("1797094252fe99a0326cf71b3a61448803efc34eef46ebec36d8ceeeb386c614"), digest(enc))
        val sealed = sender.seal(aad, plaintext)
        assertArrayEquals(hex("d0fa67bd6ebca6e21f1527db12f344529d85583a9a51294eaa48c816323a29fb"), digest(sealed))
        assertArrayEquals(plaintext, hpke.setupBaseR(enc, recipient, info).open(aad, sealed))

        // Same public KEM inputs, but now exercise the exact Wirepost v2 encoding and AES suite.
        // Expected digests were computed independently with Node's HMAC and AES-GCM APIs.
        val wire = HPKE(HPKE.mode_base, MessageProfile.HYBRID.kem, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
        fun field(size: Int, value: Int) = ByteArray(size) { value.toByte() }.code()
        val head = BatchHeader(false, field(16, 1), field(32, 2), field(16, 3), 1, field(32, 4), 1, MessageProfile.HYBRID)
        val item = PrivateMessage(head.id, head.from, head.to, head.source, 1_700_000_000_000L, "Wirepost public v2 example")
        val padded = PrivateHistory.encode(listOf(item))
        val associated = head.bytes() + ByteArray(16) { 5 } + pub
        val label = "PRIZRAK private message v2".toByteArray()
        val send = wire.setupBaseS(recipient.public, label, ikmE)
        val ciphertext = send.seal(associated, padded)
        assertArrayEquals(enc, send.encapsulation)
        assertArrayEquals(hex("0a51f933173043a467eb1043d45dc2a8881dbcde654514a92dbe67988ca9c0e6"), digest(associated))
        assertArrayEquals(hex("1b19cd845dfaa765a4c5ebbe6a04048973fec8b8b92ead1c13f4b0004d0d7263"), digest(padded))
        assertArrayEquals(hex("574bdbf29b77618c341c6ed929ecde7f23fcd9719db9170f7c47a2ea79625ebc"), digest(ciphertext))
        assertArrayEquals(padded, wire.setupBaseR(enc, recipient, label).open(associated, ciphertext))
    }

    // Published test material only. RFC 9180, Appendix A, linked CFRG test-vectors.json
    // revision 5f503c564da00b0687b3de75f1dfbdfc4079ad31, mode 0 / KEM 32 / KDF 1 / AEAD 2.
    @Test
    fun opensPublishedX25519HkdfSha256Aes256GcmVectorAndRejectsChangedContext() {
        val hpke = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256)
        val pair = hpke.deserializePrivateKey(
            hex("497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d"),
            hex("430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c"),
        )
        val info = hex("4f6465206f6e2061204772656369616e2055726e")
        val enc = hex("6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256")
        val aad = hex("436f756e742d30")
        val sealed = hex("e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a")
        val expected = hex("4265617574792069732074727574682c20747275746820626561757479")
        assertArrayEquals(expected, hpke.setupBaseR(enc, pair, info).open(aad, sealed))
        assertThrows(InvalidCipherTextException::class.java) {
            hpke.setupBaseR(enc, pair, info).open(aad + 1.toByte(), sealed)
        }
        assertThrows(InvalidCipherTextException::class.java) {
            hpke.setupBaseR(enc, pair, info + 1.toByte()).open(aad, sealed)
        }
    }

    @Test
    fun nineHybridCopiesOfAMaximumLengthMessageFitTheTransportAndDecryptIndependently() {
        val profile = MessageProfile.HYBRID
        fun route() = ByteArray(16).also(java.security.SecureRandom()::nextBytes).code()
        val source = DeviceKeys(route(), profile)
        val card = DeviceCard(source.route, source.signer.publicCode)
        val from = LocalSigner().publicCode
        val to = LocalSigner().publicCode
        val header = BatchHeader(false, route(), from, source.route, 1, to, 1, profile)
        val text = "m".repeat(2048)
        val padded = PrivateHistory.encode(listOf(PrivateMessage(header.id, from, to, source.route, 1, text)))
        assertEquals(2304, padded.size)
        val copies = List(9) { i ->
            val target = DeviceKeys(route(), profile)
            val offers = PrivateReader(target.newOffers(if (i < 4) from else to))
            assertEquals(32, offers.byte())
            val copy = source.seal(header, target.route, offers.take(profile.keyBytes), padded)
            val (used, recovered) = target.open(header.bytes() + copy, card)
            assertArrayEquals(padded, recovered)
            target.consume(used)
            assertThrows(IllegalStateException::class.java) { target.open(header.bytes() + copy, card) }
            sized(copy)
        }
        val bytes = 80 + 5 + header.bytes().size + 1 + copies.sumOf { it.size }
        assertEquals(42_845, bytes)
        assertEquals(9, copies.map { digest(it).code() }.distinct().size)
    }

    private fun hex(value: String) = ByteArray(value.length / 2) { value.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
